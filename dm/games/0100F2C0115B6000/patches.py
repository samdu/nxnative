# The Legend of Zelda: Tears of the Kingdom (0100F2C0115B6000): the rewriter's patches of this game's own builds. dm/tools/patch_nso.py loads every profile's patches.py and applies those of a module's NSO build ID;
# CUTS, OBS and FRAME_STEP as described there ("Registered patches"). Patches of Nintendo SDK module builds are in dm/tools/sdk_patches.py
import bisect
import struct
from nso_asm import ADRP, B, BL, CBNZW, NOP, STP_PRE
from nso_match import Function, MatchError

# Tears of the Kingdom 1.4.x picks a present interval each frame (1.4.3 main+0x2db174: 2 = 30 fps, 3 under load) and steps its game time by 60 / fps (int fps at timing +0x50,
# read at 1.4.3 main+0x2daa54 and main+0x3e562c). In whole-step mode int fps = 60 / step, and the float fps (timing +0x24, unused, per masagrator's FPSLocker config,
# which found the sites) the same, which the consumers read. Until the host has decided a step (the first frames) the step is the measured frame time (timing frame +0xd8, 19.2 MHz
# ticks), clamped to [1 / cap, 1 / 15 s]; game time that ran ahead after a short frame (the "lead", at most 0.25 s; totk-mobile) is paid back by later frames. Prerendered movies
# hold 30 (the host's movie flag, state +4, hle_movie.c dm_movie_hz), the D-pad menu fade starts at full rate (FPSLocker's fix) and the swapchain argument becomes 1 as in FPSLocker.
#
# All six functions are located without fixed addresses or whole-function fingerprints (anchored on the one caller of nn::oe::TryPopNotificationMessage, read1, which calls step
# directly right before reading timing +0x250), so updates that move code or reallocate registers (such as 1.4.2's D-pad fade using x25/s9 where 1.4.3 uses x24/s10) still match
# with every assumption verified in that build's code, and earlier layouts (1.0.0's interval-based timing object) fail closed cleanly.

_others = ('frame step', 'game step reader 2', 'menu fade', 'swapchain argument', 'view render size')
_anchor = '_ZN2nn2oe25TryPopNotificationMessageEPj'


def _signed(n, bits):
    return n - (1 << bits) if n & (1 << (bits - 1)) else n


def _find_word(img, te, word):
    pat = struct.pack('<I', word)
    out, pos = [], 0
    while True:
        i = img.find(pat, pos, te)
        if i < 0: return out
        if i % 4 == 0: out.append(i)
        pos = i + 4


def _overwrites_reg(module, addr, names):
    """True when the instruction at addr writes one of names without reading any of them."""
    ins = list(module.md.disasm(bytes(module.image[addr:addr + 4]), addr))
    if len(ins) != 1: return False
    rd, wr = ins[0].regs_access()
    read = {ins[0].reg_name(r) for r in rd}
    written = {ins[0].reg_name(r) for r in wr}
    return bool(written & names) and not (read & names)


def _check_reader(fn, site_off):
    """Verify ldr s0,[xR,#0x250] at site_off inside fn converts integer fps to 60.0 / float(fps) * 0.5 with s0 untouched before scvtf s0,s0; returns (site_off, cvt_off, r)."""
    words, i = fn.words, site_off // 4
    w = words[i]
    if w & 0xfffffc1f != 0xbd425000: raise MatchError(f'expected ldr s0,[xR,#0x250] at {fn.start + site_off:#x}')
    r = (w >> 5) & 31
    if r in (16, 17, 31): raise MatchError(f'reader at {fn.start + site_off:#x} uses stub register x{r}')
    cvt_i = next((j for j in range(i + 1, min(len(words), i + 16)) if words[j] == 0x5e21d800), None)
    if cvt_i is None: raise MatchError(f'no scvtf s0,s0 after reader at {fn.start + site_off:#x}')
    win = words[i + 1:min(len(words), cvt_i + 12)]
    has_60 = any(u & 0xffffffe0 == 0x52a84e00 for u in words[max(0, i - 6):min(len(words), cvt_i + 12)])
    if not has_60 or not any(u & 0xfffffc1f == 0x1e201800 for u in win) or 0x1e2c1001 not in win:
        raise MatchError(f'reader at {fn.start + site_off:#x} does not compute 60.0 / fps * 0.5')
    # s0 must stay untouched and control must not branch out or land between the load and scvtf.
    mid_addr = fn.start + site_off + 4
    mid_bytes = bytes(fn.module.image[mid_addr:fn.start + 4 * cvt_i])
    ins = list(fn.module.md.disasm(mid_bytes, mid_addr))
    if len(ins) * 4 != len(mid_bytes): raise MatchError(f'undecodable instructions after reader at {fn.start + site_off:#x}')
    s0_regs = {'s0', 'd0', 'q0', 'v0', 'b0', 'h0'}
    for op in ins:
        if op.mnemonic.startswith(('b', 'cb', 'tb', 'ret')):
            raise MatchError(f'branch {op.mnemonic} between reader and scvtf at {op.address:#x}')
        rd, wr = op.regs_access()
        if {op.reg_name(reg) for reg in (*rd, *wr)} & s0_regs:
            raise MatchError(f's0 touched between reader and scvtf at {op.address:#x}')
    targets = fn.branch_targets()
    if any(fn.start + site_off < t <= fn.start + 4 * cvt_i for t in targets):
        raise MatchError(f'branch target lands between reader and scvtf at {fn.start + site_off:#x}')
    return site_off, 4 * cvt_i, r


def _parse_step(module, start):
    """Verify the frame-step function at start and return (site_off, epilogue_off)."""
    if start not in module.functions:
        raise MatchError(f'frame step target {start:#x} is not a verified unwind function')
    fn = Function(module, start, [])
    words = fn.words
    if len(words) < 16 or words[0] & 0xffc003ff != 0xd10003ff:
        raise MatchError(f'frame step at {start:#x} does not start with sub sp,sp,#frame')
    frame = (words[0] >> 10) & 0xfff
    # Walk the prologue saves (stp/str onto sp and add x29,sp,#fp) to find the first body instruction.
    saves, idx = [], 1
    while idx < min(len(words), 12):
        w = words[idx]
        if w & 0xffc003e0 == 0xa90003e0:   # stp xRt,xRt2,[sp,#imm]
            saves.append(('stp', w & 0x3fffff))
        elif w & 0xffc003e0 == 0xf90003e0:  # str xRt,[sp,#imm]
            saves.append(('str', w & 0x3fffff))
        elif w & 0xffc003ff == 0x910003fd:  # add x29,sp,#fp
            pass
        else:
            break
        idx += 1
    if not saves or words[idx] != 0x39416009:
        raise MatchError(f'frame step at {start:#x} lacks ldrb w9,[x0,#0x58] after prologue')
    site_off = 4 * idx
    head = words[idx + 1:idx + 8]
    fw_reg = next((u & 31 for u in head if u & 0xffffffe0 == 0xaa0103e0), None)
    tm_reg = next((u & 31 for u in head if u & 0xffffffe0 == 0xaa0003e0), None)
    if fw_reg is None or tm_reg is None or 0xf9408c28 not in head:
        raise MatchError(f'frame step at {start:#x} does not match expected x0/x1 timing setup')
    # Confirm timing +0x50 receives 60 / interval and timing +0x24 is never referenced on x0 / x<tm_reg>.
    has_fps_store = any(
        words[k] & 0xffffffe0 == 0x52800780
        and any(u & 0xffe0fc00 == 0x1ac00c00 for u in words[k + 1:k + 8])
        and any(u & 0xffffffe0 == (0xb9005000 | (tm_reg << 5)) for u in words[k + 1:k + 10])
        for k in range(idx, len(words))
    )
    if not has_fps_store:
        raise MatchError(f'frame step at {start:#x} does not store 60 / interval to [x{tm_reg},#0x50]')
    for op in fn._decoded():
        if '#0x24' in op.op_str and any(r in op.op_str for r in ('[x0,', f'[x{tm_reg},')):
            raise MatchError(f'frame step at {start:#x} uses timing +0x24 at {op.address:#x}')
    if fn.uses({'v16', 'v17', 'v18', 'v19'}):
        raise MatchError(f'frame step at {start:#x} uses scratch vector registers')
    rets = [k for k, w in enumerate(words) if w == 0xd65f03c0]
    if len(rets) != 1:
        raise MatchError(f'frame step at {start:#x} has {len(rets)} returns (need one)')
    ret_i, = rets
    if ret_i < len(saves) + 1 or words[ret_i - 1] != (0x910003ff | (frame << 10)):
        raise MatchError(f'frame step at {start:#x} epilogue does not restore sp frame {frame:#x}')
    restores, ep_i = [], ret_i - 2
    while ep_i >= idx:
        w = words[ep_i]
        if w & 0xffc003e0 == 0xa94003e0: restores.append(('stp', w & 0x3fffff))
        elif w & 0xffc003e0 == 0xf94003e0: restores.append(('str', w & 0x3fffff))
        else: break
        ep_i -= 1
    if sorted(restores) != sorted(saves):
        raise MatchError(f'frame step at {start:#x} epilogue restores do not match prologue saves')
    return site_off, 4 * (ep_i + 1)


# These actor functions build a second animation clock from a literal 1/30 s and a
# per-actor factor. Match their code and direct callees across relocations. The two
# inlined sites overwrite x8 before its next use and do not use v31 anywhere.
_cloth_actors = ((0x7694, '107f0d7720f5c85c98ef0fd683aeab8423e95ef18619a730cb1921648581f5c2'),
                 (0x2088, '46cf1298f237f743d710787b1e24cdbeab4ea1bec628a9bb54a785479450eba4'),
                 (0x0ee4, '7d4529f36cc6038924f4be63a49ad34a2f86396e426b04a8a5d0bc85bb2f1add'))
# The three owners of the four integer mesh/actor fades. Their command constructors
# differ, but every increment reads the same game clock and the same 2.1f literal.
# A unique short sequence narrows the fingerprint check (many functions have the last one's size).
_fade_actors = (((0x1e380008, 0x3942792a, 0x0b080148, 0x39027928), '50ae647e52a957b9bfaac8062bdaabbf64b912bcecdbb15336942ad82a7f1713'),
                ((0x1e380008, 0x0b080128, 0x39027a88, 0xfd401be8), '19aa05da4276bc998aff0dcc9e945140f3a84729fa78d0f18fb2f094869a65d1'),
                ((0x1e38000a, 0x0b0a012b, 0xd503201f, 0x885f7e8c), 'c5a78f17fb2286d8a75cb3b34fd0b539dc8446ade05b6ca14433a5ad7e74f33e'))


def _variable_sites(fn, reader, reader2, fn_of):
    """Find the frame boundary, four secondary clock sites and four integer fades. A different actor
    implementation retains the ordinary frame step. The callee's third caller already
    supplies the ordinary clock for both pairs of arguments and needs no change."""
    module = fn.module
    off, _, r = reader
    i = off // 4
    if (i < 4 or fn.words[i - 4:i - 1] != [0x54000080, 0x91080000 | r << 5, 0xaa0003e1 | r << 16]
            or fn.words[i + 1] != 0x52a84e08):
        return None    # b.eq join; add x0,xR,#0x200; mov x1,xR; bl setter; join: read fps
    try:
        actor, inline, outline = (module.locate(size, [fingerprint]) for size, fingerprint in _cloth_actors)
        if fn.uses({'v31'}):     # our scratch at the frame boundary
            return None
        fades = []
        for words, fingerprint in _fade_actors:
            seq = struct.pack('<4I', *words)
            at = module.image.find(seq, 0, module.text_end)
            start = fn_of(at)
            if (at < 0 or at % 4 or start is None or module.image.find(seq, at + 1, module.text_end) >= 0
                    or module.fingerprint(start) != fingerprint):
                return None
            fades.append(at)
    except MatchError:
        return None
    # Fingerprints keep instructions and register assignments, masking relocated data
    # addresses. Verify that both constructors' ldr s still reads float(1/30).
    def address(page_at, load_at, width):
        page, load = fn.text[page_at // 4], fn.text[load_at // 4]
        disp = _signed(((page >> 5 & 0x7ffff) << 2) | (page >> 29 & 3), 21)
        return (page_at & ~0xfff) + disp * 4096 + (load >> 10 & 0xfff) * width

    first, second, pre_actor = fades
    for page, load, value in ((actor + 0x43a4, actor + 0x43ac, 1 / 30), (outline + 0x750, outline + 0x758, 1 / 30),
                              (first - 12, first - 8, 2.1), (second - 16, second - 8, 2.1),
                              (pre_actor - 12, pre_actor - 8, 2.1), (pre_actor + 0x70, pre_actor + 0x74, 2.1)):
        literal = address(page, load, 4)
        if literal < module.text_end or module.image[literal:literal + 4] != struct.pack('<f', value):
            return None
    # The second fps reader takes the FrameRateMgr from this GOT slot. The fade
    # operands must come from the same FrameRateMgr (not an independently scaled object).
    if (fn.text[reader2 // 4 - 4] & 0x9f00001f != 0x90000008 or fn.text[reader2 // 4 - 1] & 0xffc003ff != 0xf9400108
            or fn.text[reader2 // 4 + 1] != 0xf9400114):
        return None
    mgr = address(reader2 - 16, reader2 - 4, 8)
    if any(address(page, load, 8) != mgr for page, load in ((first - 0x13c, first - 0x134),
                                                              (second - 0x124, second - 0x11c),
                                                              (pre_actor - 0x94, pre_actor - 0x8c))):
        return None
    call_a, call_b = actor + 0x441c, outline + 0x788
    targets = [at + 4 * _signed(fn.text[at // 4] & 0x3ffffff, 26) for at in (call_a, call_b)]
    if targets[0] != targets[1]:
        return None
    return tuple(at - fn.start for at in (actor + 0x1e7c, inline + 0x698, call_a, call_b, targets[0],
                                          first, second, pre_actor, pre_actor + 0x7c))


def find_frame_step(fn):
    """Locate all six Tears of the Kingdom 1.4.x timing and render-scale functions and verify every site's instructions, branches and dead registers; returns (found, others)."""
    module = fn.module
    img, te, text = module.image, module.text_end, fn.text
    starts = sorted(module.functions)

    def fn_of(addr):
        pos = bisect.bisect_right(starts, addr) - 1
        if pos >= 0:
            s = starts[pos]
            if s <= addr < module.functions[s]: return s
        return None

    # 1 & 2. read1 (this anchor, the one caller of nn::oe::TryPopNotificationMessage) and step (its direct bl target).
    r1_hits = []
    for i in range(len(fn.words) - 1):
        w_bl, w_ld = fn.words[i], fn.words[i + 1]
        if w_bl & 0xfc000000 != 0x94000000 or w_ld & 0xfffffc1f != 0xbd425000: continue
        r = (w_ld >> 5) & 31
        pre = fn.words[max(0, i - 4):i]
        if (0x91080000 | (r << 5)) not in pre or (0xaa0003e1 | (r << 16)) not in pre: continue
        step_start = fn.start + 4 * i + _signed(w_bl & 0x3ffffff, 26) * 4
        r1_hits.append((step_start, _check_reader(fn, 4 * (i + 1))))
    if len(r1_hits) != 1:
        raise MatchError(f'{len(r1_hits)} step-call + fps-reader sites in {fn.start:#x} (need one)')
    (step_start, read1_info), = r1_hits
    step_info = _parse_step(module, step_start)

    # 3. read2: the one other ldr s0,[xR,#0x250] + 60.0 / float(fps) * 0.5 site in main.
    r2_hits = []
    for cvt_addr in _find_word(img, te, 0x5e21d800):   # scvtf s0,s0
        s = fn_of(cvt_addr)
        if s is None or s == fn.start: continue
        cvt_i = cvt_addr // 4
        for j in range(max(s // 4, cvt_i - 15), cvt_i):
            if text[j] & 0xfffffc1f != 0xbd425000: continue
            try:
                info = _check_reader(Function(module, s, []), 4 * j - s)
            except MatchError:
                continue
            if info[1] == cvt_addr - s: r2_hits.append((s, info))
    if len(r2_hits) != 1:
        raise MatchError(f'{len(r2_hits)} second fps-reader sites in main (need one)')
    (read2_start, read2_info), = r2_hits

    # 4. D-pad menu fade: unique 5-instruction pattern; base register (x24 on 1.4.3, x25 on 1.4.2) and destination (s10 / s9) are read from the code.
    fade_hits = []
    for and_addr in _find_word(img, te, 0x121c6d08):   # and w8,w8,#0xfffffff0
        i = and_addr // 4 - 3
        if i < 0 or i + 5 > len(text): continue
        if text[i] != 0x1e202008 or text[i + 1] & 0xffffffe0 != 0x1f080400 or text[i + 2] & 0xfffffc1f != 0x79402808: continue
        base, dst = (text[i + 2] >> 5) & 31, text[i + 1] & 31
        if base in (8, 31) or text[i + 4] != (0x79002808 | (base << 5)): continue
        s = fn_of(4 * i)
        if s is None or 4 * (i + 5) > module.functions[s]: continue
        fade_fn = Function(module, s, [])
        rel_i = (4 * i - s) // 4
        if (0xbc5e0001 | (base << 5)) not in fade_fn.words[max(0, rel_i - 8):rel_i]: continue
        if (0xbc1e0000 | (base << 5) | dst) not in fade_fn.words[rel_i + 5:rel_i + 24]: continue
        if 4 * i + 4 in fade_fn.branch_targets(): continue
        fade_hits.append((s, (4 * i - s, base, dst)))
    if len(fade_hits) != 1:
        raise MatchError(f'{len(fade_hits)} D-pad menu fade sites in main (need one)')
    (fade_start, fade_info), = fade_hits

    # 5. Swapchain argument: unique 20-byte triple-buffer setter (2 vs 3 buffers) and its one direct caller.
    setters = []
    for s, e in module.functions.items():
        if e - s != 20: continue
        i = s // 4
        if text[i] != 0x7200003f or text[i + 1] & 0xffffffe0 != 0x52800040 or text[i + 4] != 0xd65f03c0: continue
        t = text[i + 1] & 31
        if text[i + 2] == (0x1a800400 | (t << 16) | (t << 5) | t) and text[i + 3] & 0xffc003ff == (0x39000000 | t):
            buf_off = (text[i + 3] >> 10) & 0xfff
            if buf_off > 0: setters.append((s, buf_off))
    if len(setters) != 1:
        raise MatchError(f'{len(setters)} triple-buffer setters in main (need one)')
    (setter_start, buf_off), = setters
    swap_hits = []
    for i, w in enumerate(text):
        if w & 0xfc000000 != 0x94000000: continue
        if 4 * i + _signed(w & 0x3ffffff, 26) * 4 != setter_start: continue
        s = fn_of(4 * i)
        if s is None or 4 * i - 4 < s: continue
        prev = text[i - 1]
        if prev & 0xfffffc1f != 0x3940a001 or ((prev >> 5) & 31) == 16: continue
        # Confirm setPresentInterval (reading [x0, buf_off - 1]) is called right after.
        iv_ok = False
        for k in range(i + 1, min(module.functions[s] // 4, i + 5)):
            if text[k] & 0xfc000000 != 0x94000000: continue
            t2 = 4 * k + _signed(text[k] & 0x3ffffff, 26) * 4
            if t2 in module.functions and text[t2 // 4] & 0xfffffc00 == (0x39400000 | ((buf_off - 1) << 10)):
                iv_ok = True; break
        if iv_ok: swap_hits.append((s, (4 * i - 4 - s, int(prev))))
    if len(swap_hits) != 1:
        raise MatchError(f'{len(swap_hits)} swapchain argument callers in main (need one)')
    (swap_start, swap_info), = swap_hits

    # 6. View render size + dynamic resolution multiplier inside the same unwind function.
    view_pat = bytes.fromhex('08d0a8524008251e6108241e0401271e0610241e')
    view_hits, pos = [], 0
    while True:
        at = img.find(view_pat, pos, te)
        if at < 0: break
        if at % 4 == 0: view_hits.append(at)
        pos = at + 4
    if len(view_hits) != 1:
        raise MatchError(f'{len(view_hits)} view render size sites in main (need one)')
    view_addr, = view_hits
    view_start = fn_of(view_addr)
    if view_start is None or view_addr + 0x18 > module.functions[view_start]:
        raise MatchError(f'view render size at {view_addr:#x} is not inside a verified unwind function')
    view_fn = Function(module, view_start, [])
    if any(view_addr < t < view_addr + 0x10 for t in view_fn.branch_targets()):
        raise MatchError(f'branch lands inside view render size block at {view_addr:#x}')
    if not _overwrites_reg(module, view_addr + 0x14, {'x8', 'w8'}):
        raise MatchError(f'w8 is not overwritten after view render size at {view_addr:#x}')
    if view_fn.uses({'v7', 'v16'}):
        raise MatchError(f'view render size at {view_start:#x} uses stub registers v7/v16')
    dyn_hits = []
    for j in range(len(view_fn.words) - 3):
        if view_fn.words[j:j + 3] != [0xbd402906, 0x1e2608a5, 0x1e260884]: continue
        wb = view_fn.words[j + 3]
        if wb & 0xfc000000 != 0x14000000: continue
        target = view_start + 4 * (j + 3) + _signed(wb & 0x3ffffff, 26) * 4
        if view_start <= target < view_fn.end and _overwrites_reg(module, target, {'x8', 'w8'}):
            dyn_hits.append(4 * j)
    if len(dyn_hits) != 1:
        raise MatchError(f'{len(dyn_hits)} dynamic-resolution sites in view render size at {view_start:#x} (need one)')
    view_info = (view_addr - view_start, dyn_hits[0])

    found = {'step': step_info, 'read1': read1_info, 'read2': read2_info, 'fade': fade_info, 'swap': swap_info, 'view': view_info}
    variable = _variable_sites(fn, read1_info, read2_start + read2_info[0], fn_of)
    if variable:
        found['variable'] = variable
    others = {'frame step': step_start, 'game step reader 2': read2_start, 'menu fade': fade_start, 'swapchain argument': swap_start, 'view render size': view_start}
    return found, others


def _variable_step(ctx, reader, sites):
    """Latch the host's measured 30 Hz ratio once per frame, before either frame-rate reader.
    Both original readers keep their own half-step / full-step and game-time multipliers."""
    here, emit = ctx.here, ctx.emit
    off, _, r = reader
    join = ctx.base + off
    decision = join - 16
    ctx.site(decision, '80000054')   # b.eq join, over the optional setter
    legacy = here()
    emit(0xf901861f)                    # str xzr,[x16,#0x308]: clear the latched clock and fade phase together
    emit(0xa8c147f0)                    # ldp x16,x17,[sp],#16
    emit(0x54000041)                    # b.ne +8; original b.eq join, with original flags
    emit(B(here(), join)); emit(B(here(), decision + 4))
    start = here()
    emit(STP_PRE(16, 17, 31, -16)); emit(ADRP(16, here(), ctx.state))
    emit(0xb9400211); emit(CBNZW(17, here(), legacy) ^ 0x01000000)   # cbz w17,legacy: game's own interval
    emit(0xb9400611); emit(CBNZW(17, here(), legacy))               # cbnz w17,legacy: movie
    emit(0xf9418211); emit(CBNZW(17, here(), legacy) ^ 0x01000000)   # ldr x17,[x16,#0x300]: both clock values in one sample
    for w in (0x1e270220, 0xd360fe28,  # fmov s0,w17: raw ratio; lsr x8,x17,#32: conserved ticks from the same sample
              0xb9430a11, 0x4a510631, 0x12000231,  # prior starting parity XOR prior tick count, masked to bit 0
              0x0b080631,              # w17 = (this frame's carried 60 Hz ticks << 1) | starting parity
              0x1e260008, 0xaa088231, 0xf9018611,  # pack raw ratio in the upper word; one aligned store publishes both
              0x1e27d01f, 0x1e201bff,              # fmov s31,#30; fdiv s31,s31,s0
              0xbd02241f | r << 5,   # str s31,[xR,#0x224]  float fps for both readers
              0x1e3803f1, 0xb9025011 | r << 5,  # fcvtzs w17,s31; str w17,[xR,#0x250]
              0x1e22c000, 0x1e67d01f, 0x1e7f1800,  # fcvt d0,s0; fmov d31,#30; fdiv d0,d0,d31
              0xfd400e1f, 0x1e602be0, 0xfd000e00,  # add ratio/30 to the double game-seconds counter
              0xa8c147f0):            # ldp x16,x17,[sp],#16
        emit(w)
    emit(B(here(), join))
    ctx.put(decision, [B(decision, start)], 'latch measured game time once before the two frame-step readers')

    inline_a, inline_b, call_a, call_b, callee, *fades = (ctx.base + off for off in sites)
    for site, mul, seconds, ratio, store in (
            (inline_a, 0x1e200940, 0x1e3f0800, 0x1e3f095f, 0xbd0367ff),
            (inline_b, 0x1e210801, 0x1e3f0821, 0x1e3f081f, 0xbd0117ff)):
        ctx.site(site, struct.pack('<I', mul).hex())
        start = here(); emit(ADRP(8, here(), ctx.state))
        for w in (0xb9430d08, 0x340000a8, 0x1e27011f,  # ldr w8,[x8,#0x30c]; cbz w8,original; fmov s31,w8
                  seconds, ratio, store, mul):          # seconds *= ratio; store factor * ratio; original fmul by factor
            emit(w)
        emit(B(here(), site + 4))
        ctx.put(site, [B(site, start)], 'advance the inline cloth and hair clock by the latched interval')
    start = here(); emit(ADRP(8, here(), ctx.state))
    for w in (0xb9430d08, 0x34000088, 0x1e270104, 0x1e240842, 0x1e240863):
        emit(w)   # ldr w8,[x8,#0x30c]; cbz w8,original; fmov s4,w8; fmul s2,s2,s4; fmul s3,s3,s4
    emit(B(here(), callee))           # tail call with the original LR and ordinary clock in s0/s1
    for site in (call_a, call_b):
        ctx.site(site, struct.pack('<I', BL(site, callee)).hex())
        ctx.put(site, [BL(site, start)], 'advance only the explicit actor animation clock by the latched interval')
    # The byte fades consume floor(2.1 * FrameRateMgr.ratio) at a native 30 Hz.
    # At 44 FPS, independently truncating each fractional increment loses 16 units/s.
    # Recover the original per-30-Hz-frame increment n from the game's scaled operand,
    # then apply it over the 60 Hz ticks crossed since the preceding frame. A half-step
    # can emit zero on one frame and one on the next. A paused clock still emits zero.
    for site, rd in zip(fades, (8, 8, 10, 10)):
        convert = 0x1e380000 | rd     # original fcvtzs wD,s0
        ctx.site(site, struct.pack('<I', convert).hex())
        start = here(); emit(ADRP(16, here(), ctx.state))
        for w in (0xf9418610, 0xd360fe11, 0x34000151,  # ldr x16,[x16,#0x308]; lsr x17,x16,#32; cbz w17,original
                  0x1e27023f, 0x1e3f181f, 0x1e3803e0 | rd,  # fmov s31,w17; fdiv s31,s0,s31; fcvtzs wD,s31
                  0x53017e11,                     # lsr w17,w16,#1 (ticks from the same guest frame)
                  0x0a000210 | rd << 16, 0x12000210,  # w16 = starting parity & n & 1
                  0x1b114000 | rd << 5 | rd,      # madd wD,wD,w17,w16
                  0x13017c00 | rd << 5 | rd):     # asr wD,wD,#1: (ticks*n + (starting parity & n & 1)) / 2
            emit(w)
        emit(B(here(), site + 4))
        emit(convert); emit(B(here(), site + 4))
        ctx.put(site, [B(site, start)], 'advance the integer fade across elapsed clock ticks')
    ctx.capabilities.add('FRAME_STEP_VARIABLE')


def stub(ctx):
    """Install the ordinary frame-step and render-scale stubs, plus measured time if all its actor consumers matched."""
    here, emit, fs_site, fs_put, FS_STATE_OFF = ctx.here, ctx.emit, ctx.site, ctx.put, ctx.state
    o, f = ctx.others, ctx.found
    step, read1, read2, fade, swap, view = o['frame step'], ctx.base, o['game step reader 2'], o['menu fade'], o['swapchain argument'], o['view render size']
    step_off, epilogue_off = f['step']
    if 'variable' in f:
        _variable_step(ctx, f['read1'], f['variable'])
    # frame step (replaces ldrb w9,[x0,#0x58], the first instruction after the prologue)
    fs_site(step + step_off, '09604139')
    start = here(); emit(ADRP(16, here(), FS_STATE_OFF))
    for w in (0xbd400200,   # ldr s0,[x16]           target fps
              0x1e202008,   # fcmp s0,#0.0
              0x54000640,   # b.eq off (+50)        target 0: original path
              0xb9402202,   # ldr w2,[x16,#0x20]     step in vsyncs
              0x340001a2,   # cbz w2,elapsed (+13)   not decided yet: by the measured frame time
              0x1e230041,   # ucvtf s1,w2
              0x1e27d003,   # fmov s3,#30.0
              0x1e211872,   # fdiv s18,s3,s1
              0x1e322a52,   # fadd s18,s18,s18       fps = 60 / step
              0xbd002412,   # str s18,[x0,#0x24]     float fps
              0x52800785,   # mov w5,#60
              0x1ac208a5,   # udiv w5,w5,w2
              0xb9005005,   # str w5,[x0,#0x50]      integer fps
              0xf9401a04,   # ldr x4,[x16,#0x30]
              0x8b224084,   # add x4,x4,w2,uxtw
              0xf9001a04):  # str x4,[x16,#0x30]     vsyncs stepped
        emit(w)
    emit(B(here(), step + epilogue_off))                                # the original epilogue
    for w in (0xf9406c22,   # elapsed: ldr x2,[x1,#0xd8]  last frame time in 19.2 MHz ticks
              0x9e630041,   # ucvtf d1,x2
              0x529f0003,   # mov w3,#0xf800
              0x72a02483,   # movk w3,#0x124,lsl #16 (19,200,000)
              0x1e630062,   # ucvtf d2,w3
              0x1e621821,   # fdiv d1,d1,d2          elapsed seconds
              0xb9400604,   # ldr w4,[x16,#4]        movie flag
              0x1e27d003,   # fmov s3,#30.0
              0x7100009f,   # cmp w4,#0
              0x1e201c60,   # fcsel s0,s3,s0,ne      cap = movie ? 30 : target
              0x1e22c000,   # fcvt d0,s0
              0x1e6e1003,   # fmov d3,#1.0
              0x1e601864,   # fdiv d4,d3,d0          shortest step 1 / cap
              0x1e65d005,   # fmov d5,#15.0
              0x1e651865,   # fdiv d5,d3,d5          longest step 1 / 15
              0xfd400606,   # ldr d6,[x16,#8]        lead
              0x1e663827,   # fsub d7,d1,d6
              0x1e6448e7,   # fmax d7,d7,d4
              0x1e6558e7,   # fmin d7,d7,d5          step = clamp(elapsed - lead)
              0x1e6728c6,   # fadd d6,d6,d7
              0x1e6138c6,   # fsub d6,d6,d1          lead += step - elapsed
              0x2f00e410,   # movi d16,#0
              0x1e7048c6,   # fmax d6,d6,d16
              0x1e6a1011,   # fmov d17,#0.25
              0x1e7158c6,   # fmin d6,d6,d17         lead in [0, 0.25]
              0xfd000606,   # str d6,[x16,#8]
              0x1e671872,   # fdiv d18,d3,d7         fps = 1 / step
              0x1e624252,   # fcvt s18,d18
              0xbd002412,   # str s18,[x0,#0x24]     float fps
              0x1e380245,   # fcvtzs w5,s18
              0xb9005005,   # str w5,[x0,#0x50]      integer fps
              0xfd400e13,   # ldr d19,[x16,#0x18]
              0x1e672a73,   # fadd d19,d19,d7
              0xfd000e13):  # str d19,[x16,#0x18]    game seconds stepped
        emit(w)
    emit(B(here(), step + epilogue_off))                                # the original epilogue
    emit(0x39416009); emit(B(here(), step + step_off + 4))              # off: ldrb w9,[x0,#0x58]; back
    fs_put(step + step_off, [B(step + step_off, start)], 'frame step from the host in whole vsyncs, by elapsed time until it has decided one (state page target fps; 0 = original interval logic)')
    # the two readers of the integer fps: float fps when on; the scvtf a few instructions later moves into the stub (s0 is not touched in between)
    r1_off, r1_cvt, r1 = f['read1']
    r2_off, r2_cvt, r2 = f['read2']
    for site, cvt, r in ((read1 + r1_off, read1 + r1_cvt, r1), (read2 + r2_off, read2 + r2_cvt, r2)):
        fs_site(site, struct.pack('<I', 0xbd425000 | r << 5).hex()); fs_site(cvt, '00d8215e')
        start = here(); emit(STP_PRE(16, 17, 31, -16)); emit(ADRP(16, here(), FS_STATE_OFF))
        for w in (0xb9400211,                # ldr w17,[x16]
                  0x34000071,                # cbz w17,off (+12)
                  0xbd422400 | r << 5,       # ldr s0,[xR,#0x224]  float fps
                  0x14000003,                # b done (+12)
                  0xbd425000 | r << 5,       # off: ldr s0,[xR,#0x250]  integer fps
                  0x5e21d800,                # scvtf s0,s0
                  0xa8c147f0):               # done: ldp x16,x17,[sp],#16
            emit(w)
        emit(B(here(), site + 4))
        fs_put(site, [B(site, start)], 'game step reads the float fps (original integer fps and scvtf when off)')
        fs_put(cvt, [NOP], 'scvtf moved into the stub at the load')
    # D-pad menu fade (w8 is overwritten right after the site; base and dst vary by build: x24/s10 on 1.4.3, x25/s9 on 1.4.2)
    fade_off, fade_base, fade_dst = f['fade']
    fmadd = 0x1f080400 | fade_dst
    fs_site(fade + fade_off, '0820201e' + struct.pack('<I', fmadd).hex())
    start = here(); emit(ADRP(8, here(), FS_STATE_OFF))
    for w in (0xb9400108, 0x340001a8,                  # ldr w8,[x8]; cbz w8,off (+52)
              0x1e202028, 0x54000101,                  # fcmp s1,#0.0; b.ne go
              0x785fa008 | fade_base << 5, 0x7100151f, 0x540000a1,   # ldurh w8,[x<base>,#-6]; cmp w8,#5; b.ne go
              0x785f8008 | fade_base << 5, 0x7100151f, 0x54000041,   # ldurh w8,[x<base>,#-8]; cmp w8,#5; b.ne go
              0x1e2e1008,                              # fmov s8,#1.0
              fmadd, 0x1e202008, 0x14000003,           # go: fmadd s<dst>,s0,s8,s1; fcmp s0,#0.0; b end
              0x1e202008, fmadd):                      # off: the original fcmp s0,#0.0; fmadd s<dst>,s0,s8,s1
        emit(w)
    emit(B(here(), fade + fade_off + 8))
    fs_put(fade + fade_off, [B(fade + fade_off, start), NOP], 'D-pad menu fade starts at full rate under fractional steps (FPSLocker)')
    # swapchain argument (x16 is dead before the bl that follows)
    swap_off, swap_word = f['swap']
    fs_site(swap + swap_off, struct.pack('<I', swap_word).hex())
    start = here(); emit(ADRP(16, here(), FS_STATE_OFF))
    for w in (0xb9400210, 0x34000070, 0x52800021, 0x14000002, swap_word):   # ldr w16,[x16]; cbz w16,off; mov w1,#1; b end; off: original ldrb w1,[xR,#0x28]
        emit(w)
    emit(B(here(), swap + swap_off + 4))
    fs_put(swap + swap_off, [B(swap + swap_off, start)], 'swapchain argument 1 when on (FPSLocker)')
    # Render scale (state +0x10, float written by the loader: DM_RENDER_SCALE, 1.0 by default). view sizes each view: screen size x the view's scale (5/6 for the scene: 1600x896
    # docked) x the dynamic-resolution multiplier, clamped to 8..16384 and floored to the view's alignment. The stub multiplies both extents by the factor (s6, w8 and the flags are dead
    # at view_off: s6 is set to 8.0 right after); any factor but 1.0 also replaces the dynamic multiplier (dyn_off) with 1, so the size is fixed. 1.0 = bit-exact original
    view_off, dyn_off = f['view']
    fs_site(view + view_off, '08d0a8524008251e6108241e0401271e'); fs_site(view + dyn_off, '062940bd')
    start = here(); emit(ADRP(8, here(), FS_STATE_OFF))
    for w in (0xbd401106,   # ldr s6,[x8,#0x10]   render scale
              0x1e250840,   # fmul s0,s2,s5       (original)
              0x1e240861,   # fmul s1,s3,s4       (original)
              0x1e2020c8,   # fcmp s6,#0.0
              0x5400006d,   # b.le skip (+12)     not set
              0x1e260800,   # fmul s0,s0,s6
              0x1e260821,   # fmul s1,s1,s6
              0x52a8d008,   # skip: mov w8,#0x46800000 (original)
              0x1e270104):  # fmov s4,w8          (original)
        emit(w)
    emit(B(here(), view + view_off + 0x10))
    fs_put(view + view_off, [B(view + view_off, start)], 'view render size x the host render scale (1.0 = original)'); ctx.render_scale = 1
    start = here(); emit(0xbd402906); emit(ADRP(8, here(), FS_STATE_OFF))   # ldr s6,[x8,#0x28] (original: the dynamic multiplier); x8 is dead after it
    for w in (0xbd401107,   # ldr s7,[x8,#0x10]
              0x1e2e1010,   # fmov s16,#1.0
              0x1e3020e0,   # fcmp s7,s16
              0x54000080,   # b.eq done (+16)     scale 1: the game's dynamic resolution
              0x1e2020e8,   # fcmp s7,#0.0
              0x5400004d,   # b.le done (+8)      not set
              0x1e204206):  # fmov s6,s16         a fixed scale: no dynamic multiplier
        emit(w)
    emit(B(here(), view + dyn_off + 4))
    fs_put(view + dyn_off, [B(view + dyn_off, start)], 'dynamic resolution only at render scale 1.0')


def screen_shape(ctx):
    """Screen shape (DM_SCREEN_ASPECT, Breath of the Wild 1.9.0's patches.py ported to 1.4.3): a screen taller than 16:9 (the iPhone Duo's, about 1.43:1) gets a picture of its
    own shape. State +0x48 u32 output height, +0x4c u32 layout height, +0x50 float layout height, +0x54 u32 site mask (DM_SCREEN_ASPECT_SITES), +0x58 float screen ratio
    (0 = off), +0x5c float k = (16/9) / ratio, +0x60 float tolerance, +0xfc / +0x100 the last 64 widened fovys (loader.c). Unlike Breath of the Wild's, the 2D layer is not
    laid out for the taller screen: it is drawn as a 16:9 band in the middle (the 3D world fills the whole picture behind it), which keeps every widget's shape without moving
    them. Three parts: the output size sites (the swapchain and the 3D views take the taller height), the cameras' aspect (near-16:9 aspects take the screen's ratio and the
    fovy is widened, Breath of the Wild's and Ocarina of Time's methods) and the 2D layer's matrices (ui_band). Checked on the Mac at 1920x1344 (the title screen's emblem and
    the button guide's icons round) and on an iPhone Duo"""
    if not ctx.state: return   # no frame step placed: no state page to read
    here, emit, fs_site, fs_put, FS_STATE_OFF = ctx.here, ctx.emit, ctx.site, ctx.put, ctx.state
    ctx.capabilities.add('RENDER_1080')   # the launcher's 1080p rendering (settings.tsv fixups:RENDER_1080): the render target block's stubs below
    ctx.capabilities.add('SCREEN_ASPECT')   # the launcher's Picture shape (settings.tsv fixups:SCREEN_ASPECT)
    # The game's 1920x1080 and 1280x720 pairs (movk xN,#1080 or #720,lsl #32): each takes the host's height while its bit of state +0x54 is set and the host set one.
    # x16 is free at every site (checked: written or unused before the next call or return; 1.4.3 main+0x8c81f4 reads it and is left out)
    OUT, LAY = 0xb9404a10, 0xb9404e10   # ldr w16,[x16,#0x48] / #0x4c
    def taller_bit(site, reg, bit, load, why):
        orig = 0xf2c00000 | (0x438 if load == OUT else 0x2d0) << 5 | reg
        fs_site(site, struct.pack('<I', orig).hex())
        start = here(); emit(orig)
        emit(ADRP(16, here(), FS_STATE_OFF))
        emit(0xb9405610); emit(0x36000000 | bit << 19 | 5 << 5 | 16)   # ldr w16,[x16,#0x54]; tbz w16,#bit,back (+5)
        emit(ADRP(16, here(), FS_STATE_OFF))
        for w in (load, 0x34000050, 0xb3607e00 | reg):   # ldr w16,[x16,#off]; cbz w16,+8 (0: the game's size); bfi xN,x16,#32,#32 (the pair's height)
            emit(w)
        emit(B(here(), site + 4))
        fs_put(site, [B(site, start)], why)
    # The render target allocator's one block (its size, 0x6F00000, loaded for main+0x8cfc9c; it cannot grow): the host's extra bytes (state +0x3c0, DM_RT_BLOCK_EXTRA) go on top. x16 is free
    fs_site(0x8c9188, '68a642a9')
    start = here(); emit(0xa942a668); emit(ADRP(16, here(), FS_STATE_OFF))
    for w in (0xb9400210 | (0x3c0 // 4) << 10, 0x8b100108): emit(w)   # ldr w16,[x16,#0x3c0]; add x8,x8,x16
    emit(B(here(), 0x8c918c))
    fs_put(0x8c9188, [B(0x8c9188, start)], 'render target block size + the host\'s extra')
    # The block comes out of the Graphics module's own heap, which has no room for more: that heap (main+0x169824: x0 size, x1 → its name) takes the same extra bytes
    fs_site(0x92cdf8, '8bf2e097')
    start = here(); emit(0xf9400030); emit(ADRP(17, here(), 0x2c6c000))   # ldr x16,[x1]
    for w in (0x910dee31, 0xeb11021f, 0x54000081): emit(w)   # add x17,x17,#0x37b ("Graphics"); cmp x16,x17; b.ne +16
    emit(ADRP(16, here(), FS_STATE_OFF))
    for w in (0xb9400210 | (0x3c0 // 4) << 10, 0x8b100000): emit(w)   # ldr w16,[x16,#0x3c0]; add x0,x0,x16
    emit(B(here(), 0x169824))
    fs_put(0x92cdf8, [B(0x92cdf8, start) | 0x80000000], 'Graphics heap + the render target block\'s extra')
    for bit, (site, reg, load, why) in enumerate((
            (0xbdb584, 8, OUT, '1920x1080 beside NvInitializeGraphics (graphics init)'),
            (0xd404f0, 9, OUT, '1920x1080 at +0xb68 (display object, setup)'),
            (0xd404e0, 11, LAY, '1280x720 at +0xb70 (display object, setup)'),
            (0xd40d50, 8, OUT, '1920x1080 at +0xb68 (display object, init)'),
            (0xd40d5c, 8, LAY, '1280x720 at +0xb70 / +0xb78 (display object, init)'),
            (0xd081fc, 8, OUT, '1920x1080 at +0x260 (object 0xd080c4)'),
            (0xd08214, 8, LAY, '1280x720 at +0x268 (object 0xd080c4)'),
            (0xedfe90, 25, OUT, '1920x1080 render target descriptor'),
            (0xe64104, 10, OUT, '1920x1080 object default'),
            (0x1eba890, 10, OUT, '1920x1080 object default'),
            (0x6ee938, 10, LAY, '1280x720'),
            (0x8c3fe8, 10, LAY, '1280x720'),
            (0xd47068, 8, LAY, '1280x720'),
            (0x2880b3c, 24, LAY, '1280x720'),
            (0x2880e34, 8, LAY, '1280x720'))):
        taller_bit(site, reg, bit, load, f'screen shape site {bit}: {why} → the host\'s height')
    # The field of view, as in Breath of the Wild: sead::PerspectiveProjection (fovy +0xa0, sin / cos / tan of half of it +0xa4 / +0xa8 / +0xac, aspect +0xb0) takes a fovy of
    # 2 atan(tan(fovy / 2) x k) for a view of the screen's ratio, so 16:9's sides stay in view with more above and below. The same code as Breath of the Wild's at setFovy_
    # (1.4.3 main+0x27d53f8), the constructor (+0xc02694) and set() (+0xd4275c); the body is Breath of the Wild's (its patches.py fov_stub), tanf / atanf through 1.4.3's PLT
    # The scene cameras' aspect: unlike Breath of the Wild, whose projections took the view's ratio, two camera builders (1.4.3 main+0x9a1bc, +0x218eeb8) load a 16:9
    # constant ([main+0x2d02534]) as the aspect for the sead::PerspectiveProjection constructor and set(), so the taller view was drawn with a 16:9 projection (stretched
    # vertically; iPhone Duo, first trial). They take the screen's ratio (state +0x58) instead while it is on; the fovy stubs below then widen them. x16 is free up to the bl
    def cam_aspect(site):
        fs_site(site, '033545bd')   # ldr s3,[x8,#0x534]
        start = here(); emit(0xbd453503); emit(ADRP(16, here(), FS_STATE_OFF))
        for w in (0xb9405a10, 0x34000050, 0x1e270203):   # ldr w16,[x16,#0x58]; cbz w16,+8 (off); fmov s3,w16
            emit(w)
        emit(B(here(), site + 4))
        fs_put(site, [B(site, start)], 'scene camera aspect: the screen\'s ratio instead of 16:9 while the screen shape is on')
    cam_aspect(0x9a1bc); cam_aspect(0x218eeb8)
    # Every place that sets a projection's aspect (+0xb0, with its changed flag +8), Ocarina of Time's way (its patches.py wide_view): a value near 16:9 takes the screen's
    # ratio (state +0x58) while the screen shape is on. Near, not exact: the game cameras' own parameter is 1.7778, not 1920/1080 to the bit (Ocarina's finding; an exact test
    # changed nothing on the phone, second trial), so the test is (bits - bits(16/9 - 0.0098)) >> 18 == 0 (16/9 - 0.0098 to about + 0.02). Each site counts its passes at state
    # +0x230 + 4 x index, the widened ones at +0x224 and keeps the last other value at +0x228 (past the fovy ring at +0x100..+0x1ff, which they overwrote at +0x120..; a
    # probe or a memory dump reads them), so they tell which sites the game runs. Kinds: 'store' str sN,[xB,#0xb0]; 'const' str wN,[xB,#0xb0] of the 16:9 constant; 'arg' fmov s8,s3 at the
    # entry of set() and the constructor (the aspect argument, which their fovy stubs compare). x16 / x17 and the flags' users: checked free at each (no flag is written)
    def cnt(off): return (0xb9400211 | (off // 4) << 10, 0x11000631, 0xb9000211 | (off // 4) << 10)   # ldr w17,[x16,#off]; add w17,w17,#1; str w17,[x16,#off]
    def aspect_site(k, site, kind, n, b, why):
        orig = {'store': 0xbd00b000 | b << 5 | n, 'const': 0xb900b000 | b << 5 | n, 'arg': 0x1e204068}[kind]
        apply = 0x1e270228 if kind == 'arg' else 0xb900b011 | b << 5   # fmov s8,w17 / str w17,[xB,#0xb0]
        fs_site(site, struct.pack('<I', orig).hex())
        start = here(); emit(ADRP(16, here(), FS_STATE_OFF))
        for w in cnt(0x230 + 4 * k): emit(w)
        if kind == 'const':
            for w in (0xb9405a11, 0x34000011 | 6 << 5, apply) + cnt(0x224): emit(w)   # ldr w17,[x16,#0x58]; cbz w17,the original (+6); the ratio; widened += 1
            emit(B(here(), site + 4)); emit(orig); emit(B(here(), site + 4))
        else:
            for w in (0x1e260011 | n << 5, 0x52800010 | 0x4e39 << 5, 0x72a00010 | 0x3fe2 << 5,   # w17 = the value's bits; w16 = bits(16/9 - 0.0098)
                      0x4b100231, 0x53127e31, 0x35000011 | 9 << 5):                          # (w17 - w16) >> 18 != 0: not 16:9 (+9: other)
                emit(w)
            emit(ADRP(16, here(), FS_STATE_OFF))
            for w in (0xb9405a11, 0x34000011 | 9 << 5, apply) + cnt(0x224): emit(w)   # the ratio, 0: the original (+9); apply; widened += 1
            emit(B(here(), site + 4))
            emit(ADRP(16, here(), FS_STATE_OFF)); emit(0x1e260011 | n << 5); emit(0xb9022a11)   # other: +0x128 = the value
            emit(orig); emit(B(here(), site + 4))
        fs_put(site, [B(site, start)], f'screen shape: a 16:9 projection aspect set here takes the screen\'s ratio (site {k}: {why})')
    # Not a ratio computed from a viewport's own rectangle (1.4.3 main+0x4e9830, +0x1ff04f8, +0x253fbb4): it is already the shape of what that view renders into. The
    # inventory's model of Link is drawn into a 1920x1080 target through +0x1ff04f8, and its 16:9 taken for the screen's ratio (the fovy then widened) drew him 0.8
    # times as tall (Mac and iPhone Duo)
    for k, (site, kind, n, b, why) in enumerate((
            (0x628c7c, 'store', 0, 20, 'the game camera\'s own parameter +0x140'),
            (0xd4fdc, 'store', 0, 24, 'view update, from camera parameters +0x218'),
            (0xb43468, 'store', 0, 23, 'from parameters +0x68'),
            (0xd42748, 'arg', 3, 0, 'sead::PerspectiveProjection::set'),
            (0xc02618, 'arg', 3, 0, 'sead::PerspectiveProjection constructor'),
            (0x89ddac, 'const', 8, 21, 'a 16:9 constant with a 1280x720 viewport'),
            (0x22dc2c0, 'const', 8, 23, 'a 16:9 constant with a 1280x720 viewport'))):
        aspect_site(k, site, kind, n, b, why)
    TANF, ATANF = 0x2bb7470, 0x2bb7480
    # The game camera's own projection (1.4.3 main+0x628c14): it fills its sead::PerspectiveProjection's fields itself, setFovy_ inlined (fovy +0x13c of its parameters
    # into +0xa0, sin / cos / tan of half into +0xa4..+0xac, then the aspect +0x140 into +0xb0, site 0 above), so the fovy stubs never saw it: the aspect alone took the
    # screen's ratio and the taller picture lost 16:9's sides (a crop, the vertical view unchanged; Mac, against the 16:9 picture). Where the fovy is loaded (+0x628c3c),
    # one whose aspect is near 16:9 is widened to 2 atan(tan(fovy / 2) x k) while the screen shape is on, before the inlined code derives sin / cos / tan from it:
    # 16:9's sides kept, more above and below. From the parameter, each update, so never widened twice. s1 (0.5 there) is set again; the frame keeps x30 (the code calls next)
    fs_site(0x628c3c, '603e41bd')   # ldr s0,[x19,#0x13c]
    start = here(); emit(0xbd413e60); emit(ADRP(16, here(), FS_STATE_OFF))
    back = start + 4 * 19
    emit(0xb9405a11); emit(0x34000011 | ((back - here()) // 4) << 5)              # ldr w17,[x16,#0x58]; cbz w17,back (off)
    for w in (0xbd414261, 0x1e260031, 0x52800010 | 0x4e39 << 5, 0x72a00010 | 0x3fe2 << 5, 0x4b100231, 0x53127e31):   # s1 = aspect +0x140; (bits - bits(16/9 - 0.0098)) >> 18
        emit(w)
    emit(0x35000011 | ((back - here()) // 4) << 5)                                # cbnz: not 16:9, back
    emit(0x1e2c1001); emit(0x1e210800); emit(B(here(), TANF) | 0x80000000)        # tanf(fovy x 0.5)
    emit(ADRP(16, here(), FS_STATE_OFF)); emit(0xbd405e01); emit(0x1e210800)     # x k (state +0x5c)
    emit(B(here(), ATANF) | 0x80000000); emit(0x1e202800)                         # atanf, x 2
    assert here() == back
    emit(0x1e2c1001); emit(B(here(), 0x628c40))                                   # back: fmov s1,#0.5
    fs_put(0x628c3c, [B(0x628c3c, start)], 'game camera fovy (inlined setFovy_): widened for a view of the screen\'s ratio, 16:9\'s sides kept')
    FOV_BODY = (None, 0xbd405a01, 0x1e202028, 0x540003e0, 'ratio', 0x1e213842, 0x1e20c042, 0xbd406203, 0x1e232040, 0x5400032a,
                0xb940a269, 0x9104020a, 0x5280080b, 0xb840454c, 0x6b09019f, 0x54000260, 0x7100056b, 0x54ffff81,
                'half_to_s0', 'tanf', None, 0xbd405e01, 0x1e210800, 'atanf', 's0_to_half', 0x1e202800, 0xbd00a260,
                None, 0xb940fe0b, 0x1200156c, 0x1100056b, 0xb900fe0b, 0x9104020a, 0xbc2c5940, 'half_to_s0')
    def fov_stub(site, orig, aspect_word, half_to_s0, s0_to_half):
        fs_site(site, orig)
        start = here()
        for w in FOV_BODY:
            if w is None: emit(ADRP(16, here(), FS_STATE_OFF))
            elif w == 'tanf': emit(B(here(), TANF) | 0x80000000)
            elif w == 'atanf': emit(B(here(), ATANF) | 0x80000000)
            else: emit({'ratio': aspect_word, 'half_to_s0': half_to_s0, 's0_to_half': s0_to_half}.get(w, w))
        emit(B(here(), site + 4))
        fs_put(site, [B(site, start)], 'sead::PerspectiveProjection fovy widened for a view of the screen\'s ratio (more above and below, 16:9 sides), stored widened')
    fov_stub(0x27d53f8, '0041201e', 0xbd40b262, 0x1e204100, 0x1e204008)   # setFovy_: ratio at [x19,#0xb0], half in s8
    fov_stub(0xc02694, '0041201e', 0xbd40b262, 0x1e204100, 0x1e204008)    # constructor: aspect stored at +0xb0 before, half in s8
    fov_stub(0xd4275c, '2041201e', 0x1e204102, 0x1e204120, 0x1e204009)    # set(): ratio still in s8, half in s9
    # The 2D layer's own matrix: the UI renderer (1.4.3 main+0x10d29f0) copies a stored 4x4 (its object + 0x10) into each draw's uniform block through the leaf at
    # main+0x10cc93c (ldp q0..q3; stp q0, q1, [x1]; stp q2, q3, [x1, #0x20]). |m11| / m00: the text is drawn into small targets and composited with the flipped matrix (m11 < 0). Found with DM_PROBE_WATCH on the title screen's uniform block (Mac, heap + 0x49a16410): an ortho
    # of 1920x1080 (m00 2/1920, m11 2/1080), drawn over the whole taller picture. In the copy, a matrix whose m11 / m00 is 16:9 has row 1 divided by k: the 2D layer is drawn
    # as a 16:9 band in the middle, nothing stretched; the stored matrix stays. Assembled with clang (v4-v7, x16, x17 free in the leaf). Counts at state +0x224
    UI_BAND = (0x5e040404, 0x5e0c0425, 0x1e2418a6, 0x1e20c0c6, 0x1e2600d1, 0x5289c730, 0x72a7fc50, 0x4b100231, 0x53127e31, 0x35000171, 'adrp',
               0xb9405a11, 0x34000111, 0xbd405e06, 0x1e2e1007, 0x1e2618e6, 0x4f869021, 0xb9422611, 0x11000631, 0xb9022611, 0xad000420, 'back')
    # The text is drawn into small targets and composited with the flipped matrix times the quad's own (main+0x10b7be0 multiplies them and stores the product at
    # +0x10b7cb0): at main+0x10b7c4c, before the multiply, v0-v3 hold the flipped 16:9 ortho; its row 1 scaled there carries through the product (v4-v7 are written after)
    def ui_band(site, orig, why):
        fs_site(site, struct.pack('<I', orig).hex())
        start = here()
        for w in UI_BAND:
            if w == 'adrp': emit(ADRP(16, here(), FS_STATE_OFF))
            elif w == 'back': emit(B(here(), site + 4))
            elif w == 0xad000420: emit(orig)   # the original instruction
            else: emit(w)
        fs_put(site, [B(site, start)], why)
    ui_band(0x10cc944, 0xad000420, 'screen shape: the 2D layer\'s 16:9 ortho matrix copied as a 16:9 band in the middle of the taller picture')
    ui_band(0x10b7c4c, 0xf9401069, 'screen shape: the text composites\' 16:9 ortho (before the quad\'s matrix) as a 16:9 band in the middle')
    # Projection texgen (nn::ui2d's texture coordinate generation, main+0x10d3bf8; its types 3 to 6) maps a pane's positions to the screen through an ortho of the
    # screen size (s1 width, s0 height, from the layout or the captured texture) times the pane's global matrix. The screen it samples (a Capture pane's grab of the
    # frame: the ability wheel's frozen background) is the whole taller picture, which the band draws as 1080 / k of the layout's height: with 16:9's height the
    # picture came back 0.8 as tall, clamped streaks above and below. At main+0x10d3cc4 (types 3 to 6 only), a 16:9 size has its height multiplied by k (state
    # +0x5c, 16:9 over the screen's ratio), the band's own scale. Counts at state +0x260
    fs_site(0x10d3cc4, '08102c1e')
    start = here()
    for w in (0x1e201822, 0x1e260051, 0x5289c730, 0x72a7fc50, 0x4b100231, 0x53127e31, 0x35000131,   # w / h near 16:9, else the original
              'adrp', 0xb9405a11, 0x340000d1, 0xbd405e02, 0x1e220800,                            # ratio on (state +0x58); h x k (state +0x5c)
              0xb9426211, 0x11000631, 0xb9026211, 0x1e2c1008):                                   # count; fmov s8,#0.5 (the original)
        emit(ADRP(16, here(), FS_STATE_OFF) if w == 'adrp' else w)
    emit(B(here(), 0x10d3cc8))
    fs_put(0x10d3cc4, [B(0x10d3cc4, start)], 'screen shape: projection texgen from a 16:9 screen size samples the whole taller picture (height x k)')
    # The HUD camera's matrix (doUpdateMatrix, 1.4.3 main+0x27d5438): Breath of the Wild's stub, the same leaf code
    fs_site(0x27d5444, '0188552d')
    start = here(); emit(0x2d558801); emit(ADRP(16, here(), FS_STATE_OFF))   # ldp s1,s2,[x0,#0xac] (tan, aspect)
    for w in (0xb9422209, 0x11000529, 0xb9022209,   # matrices built += 1 (state +0x220; w9 is free in this leaf)
              0xbd405a10, 0x1e202208, 0x54000320, 0xbd407611, 0x1e313851, 0x1e20c231, 0xbd407a12, 0x1e322220, 0x5400026a,   # ratio on; aspect 16:9
              0x2d534811, 0x1e2e1013, 0x1e332220, 0x540001e1, 0xbd407e13, 0x1e332240, 0x54000181,                          # near 1, far 10000
              0x1e204202,                                                                                                  # aspect = ratio
              0xb940a009, 0x9104020a, 0x5280080b, 0xb840454c, 0x6b09019f, 0x540000a0, 0x7100056b, 0x54ffff81,             # fovy widened already: done
              0xbd405e11, 0x1e310821):                                                                                     # tan x k
        emit(w)
    emit(B(here(), 0x27d5448))
    fs_put(0x27d5444, [B(0x27d5444, start)], 'PerspectiveProjection matrix: the HUD camera (16:9, near 1, far 10000) takes the screen\'s ratio and a widened vertical angle')
    # The HUD at the taller screen's edges and full-screen backgrounds stretched (duo_anchor.c, parameters at state +0x80..+0x98 from loader.c): with the band stubs
    # above the 2D keeps its proportions, and duo_calc moves the widgets at the 16:9 space's top and bottom out to the screen's edges. It runs once a pane's global
    # matrix is stored by the base matrix calculation (main+0x593060, nn::ui2d::Pane vtable slot 26; TextBox's and Window's call it), on both its paths: inline
    # (main+0x5931b0, after the store at +0x5931a8, and where flags +0x58 bit 6 jump past it) and through main+0x10d7538 (called at +0x59310c; main+0x593110 reloads the
    # flags). At both sites only w8 (the flags, reloaded) is live of the call-clobbered registers; the frame keeps x30. The words: `clang -target arm64-apple-macos -O2
    # -ffreestanding -fno-builtin -fno-stack-protector -fno-jump-tables -fno-asynchronous-unwind-tables -c duo_anchor.c`, its __text as 32-bit words (no relocations)
    ANCHOR = (
        'bd4000201e2f10011e2108001e202008540005a1bd4004241e2e10001e20208054000ded1e3e10051e25288052a880e81e2701011e210800bd405403bd4084011e2108621e2188661e2020481e224cc2'
        '52a890e81e2701061f0614851e2520401e2418441e3010051f0508051e255c8439416008121a01081e2020487a40c90454000ae01e26006812002508710a951f54000a811e2218801e2008601e202008'
        '1e2c10011e3c10021e214c411e2210021f0204001e3800081e02f900bd005400d65f03c0f9400c08b50000a8b9409c09528054aa33002549b9009c092d4a0803bd4084061e2608411e2688441e202028'
        '1e214c84bd408c011e2140251e2020281e214ca552a84e091e2701271e2720a0540003c5bd4018301e2f10071e270a101e30208054000328bd4070101e3008701e20c210f9401409bd4010311e270a27'
        '1e2722005400018bbd407c071e20c0e75290000a72a8894a1e2701501e30208052a84e0a1e2701501e30a4e01a9f57ea37000bca5290000a72a890ca1e2701471e27208054000b2ab40002a81e260029'
        'bd4008261e2f10071e2708c65298000a72a891ea1e2701475288000a72a8a06a1e270150aa0803eaf9400d4bb40004abbd4055511e272220540000acbd4051511e302220aa0b03ea54ffff0dd65f03c0'
        '1e26002812002508710a951f54000a611e2218801e2008211e2020281e2c10021e3c10031e224c6252a8b0081e2701031f0308215ea1b8215e21d82152a730081e2701024e0404436e040403fd404400'
        '4e0404636e0c0443bd4080026e0c04226e1804026e22dc603d802000d65f03c01e2620a054000985bd400c261e2f10071e2708c752a8590a1e2701501e3020c052a86e0a1e2701461e26cce61e2620a0'
        '54fffae4bd407c061e20c0c652a87f4a1e2701471e2720c054fffa2452a84e0a1e27014652a8690a1e270147aa0803eaf9400d4bb400068bbd408d501e20c2101e26220054fff8cabd4051501e272200'
        '54fff86cbd4055501e272200aa0b03ea54fffe8d17ffffbe9100800ab4000c283941600836300be8eb0a013f54000ba01e2020c854fff6c01e26004812002508710a951f54fff64052a890e81e270101'
        '1e21208054000e251e2010011f0110001e2418001400006eb9408c0812002509710a953f54fff4c11e2701011e2140021e2020281e20cc401e2128001e2020081e2c10011e3c10021e214c411e221002'
        '1f0204001e3800081e02f900bd008c00d65f03c012002529710a953f54fff2801e3c10061e2608841e2428a452a880e91e2701251e25208054fff1aaaa0803e9b9408d2a1200254a710a955f54fff100'
        'f9400d29b5ffff6991008109f9401508eb09011f540003c05280000a52a86e0b1e270164d100210beb00017f54000240bd4049051e2320a0540001e1bd4085051e2020281a9fc7ebbd404d061e2020a8'
        '1a9fd7ec1e2220c0540000e11e20c0a61e2020a81e2414c0540000654a0c016b3707ed6bf9400508eb09011f540000807100fd5f1100054a54fffce31e2140021e2020281e22cc001e2028201e260008'
        '528054a933002528b9008c08d65f03c0eb0a013f54ffeb411e2020c854ffeb001e2600c812002508710a951f54ffea8052a890e81e2701021e222080540000a51e2010021f0210001e24180014000002'
        'bd400420bd4080021e220802bd0080021e2008c21e260048528054a933002528b9008408bd4088021e2208021e2008202d110002d65f03c0bd4004201e2008401e260008528054a933002528b9005408'
        'd65f03c0')
    anchor_code = here()
    for i in range(0, len(ANCHOR), 8): emit(int(ANCHOR[i:i + 8], 16))
    for site, orig, tail, why in (
            (0x5931b0, '36008052', (0x39416268, 0x52800036), 'inline path'),   # mov w22,#1 → ldrb w8,[x19,#0x58]; mov w22,#1
            (0x593110, '68624139', (0x39416268,), 'common path')):             # ldrb w8,[x19,#0x58]
        fs_site(site, orig)
        start = here()
        emit(0xaa1303e0); emit(ADRP(1, here(), FS_STATE_OFF)); emit(0x91020021)   # mov x0,x19; x1 = state + 0x80
        emit(B(here(), anchor_code) | 0x80000000)                                  # bl duo_calc
        for w in tail: emit(w)
        emit(B(here(), site + 4))
        fs_put(site, [B(site, start)], f'Pane matrix calculation ({why}): a HUD widget at the edge moved to the taller screen\'s edge, full-screen backgrounds stretched (duo_anchor.c)')
    # The shape turned while the game runs (a TV: loader.c dm_screen_shape_wide): the library computes a matrix again only for a dirty pane (flags +0x58 bit 4) or below one that
    # was (w3), so the hearts and the clock kept the places of the shape before. Where Calculate decides (main+0x5930f0; x19 the pane, x9 its parent, w8 its flags, w3 forced by
    # the parent), a root whose tag (duo_anchor.c: its global z's low 10 bits) does not match the shape (state +0x80, 0 = 16:9) is forced: that reaches every pane below, a
    # hidden one is marked dirty for when it shows, and a layout not calculated now is caught at its next turn. x16, x17 are free there, the flags are not read
    fs_site(0x5930f0, '09011c12')   # and w9,w8,#0x10
    start = here()
    emit(0xb5000009 | 11 << 5); emit(ADRP(16, here(), FS_STATE_OFF))              # cbnz x9,the original (+11)
    for w in (0xb9408210, 0xb9409e71, 0x12002631, 0x510a9631,                     # w16 = the shift's bits; w17 = (z's bits & 0x3ff) - 0x2a5
              0x34000010 | 3 << 5, 0x34000011 | 4 << 5, 0x14000002,               # taller: cbz w17 (tagged) the original, else force; 16:9 (+3):
              0x35000011 | 2 << 5, 0x32000063):                                   # cbnz w17 (no tag) the original; force: orr w3,w3,#1
        emit(w)
    emit(0x121c0109); emit(B(here(), 0x5930f4))
    fs_put(0x5930f0, [B(0x5930f0, start)], 'Pane::Calculate: a root laid out for the other screen shape is computed again, with everything below it')
    # The pre-rendered cutscenes' draw (the movie player's, main+0x2b43714): Ocarina of Time's stub (its patches.py, movie draw), the same code here. The sead::Viewport at x29 - 0x60
    # (min x, y at +0x8, +0xc, max x, y at +0x10, +0x14) is the whole frame buffer, so the 16:9 movie filled the taller picture (iPhone Duo: 1.24 times too tall). While the shape
    # is on, a rect taller than 16:9 becomes 16:9 about its centre before main+0x6a44 applies it. x16, x17 and s0-s7 are free there
    fs_site(0x2b43714, '69a241a9')   # ldp x9,x8,[x19,#0x18]
    start = here(); emit(0xa941a269); emit(ADRP(16, here(), FS_STATE_OFF))
    for w in (0xb9405a11, 0x34000271, 0xd10183b1,                                 # ldr w17,[x16,#0x58] (0 = 16:9, or a TV); cbz w17,out; sub x17,x29,#0x60
              0x2d410620, 0x2d420e22, 0x1e203844, 0x1e213865,                     # ldp s0,s1,[x17,#8]; ldp s2,s3,[x17,#0x10]; s4 = width, s5 = height
              0x52a7e210, 0x1e270206, 0x1e260886, 0x1e2620a0, 0x5400012d,         # s6 = width x 9/16; fcmp s5,s6; b.le out
              0x1e2638a7, 0x52a7e010, 0x1e270204, 0x1e2408e7, 0x1e272821, 0x1e273863,   # s7 = half the rest; s1 += s7; s3 -= s7
              0xbd000e21, 0xbd001623):                                            # str s1,[x17,#0xc]; str s3,[x17,#0x14]
        emit(w)
    emit(B(here(), 0x2b43718))   # out
    fs_put(0x2b43714, [B(0x2b43714, start)], 'Pre-rendered cutscene viewport kept 16:9 about its centre on a taller screen')
    # Recall's cursor: main+0x1cfca60 turns it into a position (0 to 1 across and down the screen), which goes both to the reticle (a pane, drawn in the 16:9 band) and to the
    # request for the object under it (main+0x1bd0ce4 begins one, +0x1bd0dac moves it; its x and y at +0x684 and +0x688, the player object). A compute shader reads the picture's
    # objects there (constants written at main+0x76ac18), and the picture is the taller one: away from the middle it looked k times as far up or down as the reticle was drawn
    # (Mac, 4:3: the reticle on a dropped sword found nothing, a quarter of the way back to the middle found it). The request takes 0.5 + (y - 0.5) / k; the reticle keeps its
    # own. The other caller of +0x1bd0ce4 (main+0x2415934) asks for the middle, the same either way. s1, s2, x16 and x17 are free at both
    for site, orig, load in ((0x1bd0d74, '600640bd', 0xbd400660), (0x1bd0db4, '200440bd', 0xbd400420)):   # ldr s0,[x19,#4] / [x1,#4]
        fs_site(site, orig)
        start = here(); emit(load); emit(ADRP(16, here(), FS_STATE_OFF))
        for w in (0xb9405a11, 0x34000011 | 6 << 5,                             # ldr w17,[x16,#0x58]; cbz w17,back (16:9, or a TV)
                  0xbd405e01, 0x1e2c1002, 0x1e223800, 0x1e211800, 0x1e222800):   # s1 = k (state +0x5c); s0 = (s0 - 0.5) / k + 0.5
            emit(w)
        emit(B(here(), site + 4))
        fs_put(site, [B(site, start)], 'Recall looks for an object where its reticle is drawn on a taller screen')
    # The layout's own recomputation of a subtree's matrices outside Calculate (main+0x10d8130, recursive: a dirty pane's matrix through main+0x10d7538 at +0x10d816c,
    # x20 the pane, then its children), which clears the dirty flag: without the shift here a pane it reached stayed in the 16:9 band, Calculate no longer recomputing it
    # (the pause menu's top and bottom walls, P_ImageU_00 / P_ImageD_00 at 480)
    fs_site(0x10d816c, 'f3fcff97')
    start = here()
    emit(B(here(), 0x10d7538) | 0x80000000)                                        # bl the matrix calculation, as before
    emit(0xaa1403e0); emit(ADRP(1, here(), FS_STATE_OFF)); emit(0x91020021)       # mov x0,x20; x1 = state + 0x80
    emit(B(here(), anchor_code) | 0x80000000)                                      # bl duo_calc
    emit(B(here(), 0x10d8170))
    fs_put(0x10d816c, [B(0x10d816c, start)], 'Pane subtree matrix recalculation: the same edge rule and stretch (duo_anchor.c)')


# Anchored on the one caller of nn::oe::TryPopNotificationMessage (read1, which calls step directly), locating all six functions and verifying every site's instructions, branches and
# dead registers in each build's code: survives updates that move code or change register allocation (1.4.3 checked byte-identical; 1.4.2's x25/s9 menu fade variant covered).
MATCH_FRAME_STEP = {'main': [
    {'name': '60 fps frame step and render scale', 'calls': _anchor, 'others': _others, 'find': find_frame_step, 'stub': stub,
     'reviewed': [
         {'step': (0x18, 0x110), 'read1': (0x34, 0x4c, 19), 'read2': (0x4c, 0x58, 22), 'fade': (0x130, 24, 10), 'swap': (0x1a4, 0x3940a261), 'view': (0x9c, 0x15c),
          'variable': (-0x93b74, 0x6aee4, -0x915d4, -0x4ed88, -0x39be0, -0x232f5c, 0x683304, 0x33abc4, 0x33ac40)},   # 1.4.3
         {'step': (0x18, 0x110), 'read1': (0x34, 0x4c, 19), 'read2': (0x4c, 0x58, 22), 'fade': (0x130, 25, 9), 'swap': (0x1a4, 0x3940a261), 'view': (0x9c, 0x15c)},    # 1.4.2 fade registers (x25/s9)
     ]},
]}

# 1.4.3's own addresses: the screen shape's stubs, with the state page of the frame step placed above (none without it)
STUBS = {'277178b7dba1b6d4949a84778d4abc58': screen_shape}

# How general each patch is and could be (dm/tools/docs_patches.py "Binding", listed in docs/agents/game-patches.md): what, its binding now, the loosest it could have (goal),
# purpose, why; blocked or kept: why the gap stays open (cannot close yet, or left open on purpose); checked: what was checked on game files (else a judgement)
BINDING = [
    {'what': 'fractional game, cloth and integer fade clocks', 'now': 'game', 'goal': 'game', 'purpose': 'frame rate',
     'why': 'the timing object, four actor animation sites and four byte fades belong to this game. Matching the actor functions and direct callees plus the relocated '
            'time constants and shared FrameRateMgr slot allows code movement across updates. A changed clock layout retains the ordinary frame step.',
     'checked': '1.4.3 main, including the unmodified third animation caller. ARM64 execution covers both timing decisions, actor time factors and the carried 44/53 FPS fade increments'},
    {'what': '60 fps frame step and render scale', 'now': 'game', 'goal': 'game', 'purpose': 'frame rate',
     'why': "the game's own 1.4.x timing object, anchored on the one caller of nn::oe::TryPopNotificationMessage (which calls the frame step directly) and locating all six functions "
            'and their registers structurally with full code checks, so updates that move code or reallocate registers (such as 1.4.2\'s D-pad fade using x25/s9 vs 1.4.3\'s x24/s10) match '
            'without per-build addresses or whole-function fingerprints; no engine sibling shares the code (BotW, SMO, MK8D, ACNH, Splatoon 2 / 3, Kirby, Mario Party, Ocarina, Smash, '
            'Metroid Dread, Origami King: no exact match, 2026-11-09)',
     'checked': '1.4.3 main: all six functions located uniquely and rewritten byte-identical to the former fingerprinted rule; 1.0.0 main (different interval-based timing object): '
                'fails closed cleanly with no state page; 1.4.2\'s nine sites and x25/s9 fade registers verified against PR #793 disassembly and synthetic image tests'},
]
