// The iPhone Duo's taller screen for Tears of the Kingdom 1.4.3's 2D (nn::ui2d, the library Donkey Kong Bananza's and Mario Kart World's duo_anchor.c serve): Breath of the
// Wild 1.9.0's duo_anchor.c, its general rules only. The band stubs (patches.py ui_band) draw the 2D, laid out in a 1920x1080 space, as a 16:9 band across the middle of
// the taller picture, unstretched; this moves a widget at that space's top or bottom edge out by the extra half-height (132 at 1.43) with everything below it, so it
// sits at the screen's edge, and stretches a full-screen background to the taller screen.
// Entry point duo_calc, from the base pane's global matrix calculation (main+0x593060, Pane vtable slot 26; TextBox's and Window's call it, Capture's after its own) once
// the matrix has been stored and before the children's are computed (patches.py). The library recomputes a matrix only when the pane or a parent changed, so a shift is
// added once per computation. Pane: parent +0x18, child list head +0x20 (first child +0x28), size +0x50, global matrix 3x4 row-major +0x70 (scale +0x70 / +0x84,
// translation +0x7c / +0x8c), name +0xb0.
// st (state page + 0x80, loader.c): st[0] the shift in the 720 space (layout half-height - 360; 0 = off), st[1] the vertical stretch (layout height / 720), st[2] the
// edge distance, st[3] the inner rule's distance (240 in the 1080 space unless set above 100, DM_SCREEN_HUD's second field), st[4] / st[5] a full-screen pane's width / height, st[6]
// the tallest pane still stretched; all in the 720 space, x 1.5 here. Compiled to position-independent code with no data (patches.py has the words)
typedef unsigned int u32;
static inline float fab(float x) { return x < 0 ? -x : x; }
static inline float f(const char *p, int off) { return *(const float *)(p + off); }
static inline const char *parent(const char *p) { return *(const char *const *)(p + 0x18); }

// The panes the edge rule moved, with the global y each had once moved: state +0x1000, {pane, y} entries (16 bytes; 768 to the state page's end, 256 with the
// trials' records at +0x2000), next at +0xff8. A pane counts as carrying the shift only while its matrix still holds that y: one computed again without the shift (a
// list scrolled back inside the edge, a menu laid out again) no longer counts, nor does a freed pane whose memory a new one took (a plain list of moved panes blocked
// the inventory cursor under a pane moved long before). A new entry takes the first free or stale one from next on; a live one is never overwritten (game
// memory stays mapped: a freed pane's y is read, not used)
#ifndef RING   // -DRING=<n>: a smaller ring, for trials of a full one
#ifdef DUO_DEBUG
#define RING 256
#else
#define RING 768
#endif
#endif
struct moved { const char *pane; float y; u32 pad; };
static inline __attribute__((always_inline)) struct moved *ring(const float *st) { return (struct moved *)((char *)st - 0x80 + 0x1000); }
static inline __attribute__((always_inline)) int carries(const float *st, const char *p) {
    struct moved *r = ring(st);
    for (int i = 0; i < RING; i++) if (r[i].pane == p) return r[i].y == f(p, 0x8c);
    return 0;
}

#ifdef DUO_DEBUG
// trials: a record of the rule's decisions for panes near the edges (state +0x2000, 120 records of 64 bytes: name 24, y, parent y, width, height, action, pane,
// parent; next at +0x1ff8), read with DM_CTL memdump
static inline __attribute__((always_inline)) void rec(const char *pane, const float *st, float ty, float gw, float gh, u32 act) {
    char *b = (char *)st - 0x80; u32 *n = (u32 *)(b + 0x1ff8); char *r = b + 0x2000 + (*n % 120) * 64; *n += 1;
    for (int i = 0; i < 24; i++) r[i] = pane[0xb0 + i];
    const char *p = parent(pane); float pt = p ? f(p, 0x8c) : 9999;
    __builtin_memcpy(r + 24, &ty, 4); __builtin_memcpy(r + 28, &pt, 4); __builtin_memcpy(r + 32, &gw, 4); __builtin_memcpy(r + 36, &gh, 4); __builtin_memcpy(r + 40, &act, 4);
    __builtin_memcpy(r + 48, &pane, 8); __builtin_memcpy(r + 56, &p, 8);
}
#define REC(a) do { if ((a) != 8 && (a) != 3 && (fab(g[7]) >= 400 || (a) == 1)) rec(pane, st, g[7], gw, gh, (a) | (u32)(unsigned char)pane[0x58] << 8); } while (0)
#else
#define REC(a) do { } while (0)
#endif

void duo_calc(char *pane, const float *st) {
    const float u = 1.5f;   // the 1920x1080 space against st's 720 one
    float d = st[0] * u; if (d == 0) return;
    float *g = (float *)(pane + 0x70);
    float gw = fab(f(pane, 0x50) * g[0]), gh = fab(f(pane, 0x54) * g[5]);
    int leaf = *(char *const *)(pane + 0x28) == pane + 0x20;   // no children: a stretch is not inherited
    // a full-screen background (as wide as the screen, centred, at least 810 tall), or a piece as tall as the 16:9 space at any width (the pause menu's side frames,
    // P_FrameLCore_00 228 x 1080 at x -960; the map's layer tab, P_TabBase_00 300 x 1080): stretched to the taller screen
    if (fab(g[7]) < 60 && gh <= st[6] * u && ((gw >= st[4] * u && fab(g[3]) < 60 && gh >= 810) || gh >= 1076)) {
        if (leaf && g[5] != 0) { float k = gh < 1080 ? (gh + 2 * d) / gh : st[1]; g[4] *= k; g[5] *= k; g[6] *= k; g[7] *= k; }
        REC(1);
        return;
    }
    // the edge rule: a pane past the edge distance moves out by the extra half-height unless an ancestor carries the shift (everything below a moved pane follows: a
    // child's matrix is computed from its parent's). Roots are never moved (Bananza: a root moved past the 16:9 space's edge took its HUD out of view)
    const char *p = parent(pane);
    if (!p) { REC(2); return; }
    float edge = st[2] * u, ty = g[7];
    // nothing inside a pane larger than the screen (the map's and minimap's terrain and icon layers, Pa_Map_00 36002 x 30002, Pa_MapIcon_00 1860 x 1236): they scroll
    // and zoom, and their icons near the edges went out with the edge rule (a pin on the map screen 132 above the others). The local size: the minimap's icon layer
    // is scaled 0.9. Its own anchor (N_Cut_02, above it) moves, and the layer follows
    for (const char *a = p; parent(a); a = parent(a)) if (f(a, 0x54) > 1150 || f(a, 0x50) > 2100) { REC(8); return; }
    if (fab(ty) < edge) {
        // the inner rule: a HUD widget placed by small centred nulls only (each ancestor below the root at most 200 x 200 and within 60 of the middle) moves from
        // 240 on when it is in a corner (500 or more from the middle across; the inventory's stamina and temperature gauges at x 117, y 387 and 298, under such nulls,
        // moved apart from the effects listed below them): the HUD's corner clusters (the L button guide at 315 under N_LButton_00, the minimap's N_Cut_00 at -360 and the sensor at -273 under N_InOut_00 /
        // N_All_00 at 0) stayed in the 16:9 band while the hearts beside them (465) moved. Not inside larger panes: the inventory's first row of items (304.5 under
        // Pa_SlideList_00, 1829 x 1126) left its cursor and the rows below. DM_SCREEN_HUD's second field (above 100, 720 space) sets another distance for trials
        float inner = st[3] > 100 ? st[3] * u : 240;
        if (fab(ty) < inner || fab(g[3]) < 500) { REC(3); return; }
        for (const char *a = p; parent(a); a = parent(a)) if (fab(f(a, 0x8c)) >= 60 || f(a, 0x50) > 200 || f(a, 0x54) > 200) { REC(9); return; }
    }
    // a pane whose matrix still holds the shift it was given: reached again without a recomputation (flags +0x58 bit 6 jump to the inline path's hook past the
    // calculation), it is not moved twice
    if (carries(st, pane)) return;
    // wholly outside the 16:9 space: a pane waiting off the screen to slide in, not one anchored at the edge. One across the edge moves (the pause menu's top and
    // bottom walls and their glow, P_FrameLLightU_00 1920 x 224 at 542, stayed as a line across the map)
    if (fab(ty) - gh / 2 >= 540) { REC(4); return; }
    for (const char *a = p; a; a = parent(a)) if (carries(st, a)) { REC(6); return; }   // an ancestor carries the shift (the whole chain: checking only the
    // parent let each level of a widget move once more)
    // its entry: its own, or the first free or stale one from next on. With none (every entry live) it is not moved: left in the band rather than moved where an
    // evicted ancestor's widgets would be moved twice (with a ring of 24, the hearts went off the screen)
    struct moved *r = ring(st);
    u32 *next = (u32 *)((char *)st - 0x80 + 0xff8);
    int k = -1;
    for (int i = 0; i < RING; i++) if (r[i].pane == pane) { k = i; break; }
    if (k < 0) {
        u32 j = *next % RING;
        for (int i = 0; i < RING; i++, j = j + 1 == RING ? 0 : j + 1) if (!r[j].pane || r[j].y != f(r[j].pane, 0x8c)) { k = (int)j; *next = j + 1; break; }
        if (k < 0) { REC(5); return; }
    }
    g[7] = ty + (ty > 0 ? d : -d);
    REC(7);
    r[k].pane = pane; r[k].y = g[7];
}
