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

// A moved pane is marked in its own matrix: the low 10 bits of its global y (+0x8c) hold a tag, 0.03 px or less at a moved pane's distance from the middle. It
// counts as carrying the shift (for itself and everything below it) only while its matrix holds the tag: one computed again without the shift no longer counts. No
// list of moved panes: a list's stale entries cannot be checked (a freed pane's page may be unmapped, PROT_NONE in the host), and a full one evicted live panes, whose
// widgets then moved twice (with 24 entries the hearts went off the screen). A pane computed untagged has those bits by chance about once in 1024 (layout values,
// whole or halves, have them zero): it is then taken as moved and stays in the band
static inline u32 bits(float y) { u32 b; __builtin_memcpy(&b, &y, 4); return b; }
static inline int carries(const char *p) { return (bits(f(p, 0x8c)) & 0x3ff) == 0x2a5; }
static inline int stretched(const float *g) { return (bits(g[5]) & 0x3ff) == 0x2a5; }
static inline float tagged(float y) { u32 b = (bits(y) & ~0x3ffu) | 0x2a5; float t; __builtin_memcpy(&t, &b, 4); return t; }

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
#define REC(a) do { if ((a) != 8 && (a) != 3 && (fab(g[7]) >= 400 || (a) == 1 || (a) == 12)) rec(pane, st, g[7], gw, gh, (a) | (u32)(unsigned char)pane[0x58] << 8); } while (0)
#else
#define REC(a) do { } while (0)
#endif

// The shape turned 16:9 while the game runs (a TV: loader.c dm_screen_shape_wide, st[0] = 0, st[1] kept). A pane computed again is in place by itself; one whose matrix is kept
// (flags +0x58 bit 6) holds what it was given, so it is taken back here: a grown Capture's height, a stretch, a move. Rounded, which clears the tag
static inline float rnd(float x, float s) { return (float)(int)(x * s + (x < 0 ? -0.5f : 0.5f)) / s; }
static inline __attribute__((always_inline)) void undo(char *pane, float k) {
    float *g = (float *)(pane + 0x70), *h = (float *)(pane + 0x54), d = 540 * (k - 1), gh = fab(*h * g[5]), was = gh < 1080 * k - 1 ? gh - 2 * d : gh / k;
    if (!(pane[0x58] & 0x40) || !(gh > 0)) return;
    if ((bits(*h) & 0x3ff) == 0x2a5) *h = rnd(*h * (was / gh), 4);
    else if (stretched(g)) { float q = was / gh; g[4] *= q; g[5] = rnd(g[5] * q, 4096); g[6] *= q; g[7] *= q; }
    else if (carries(pane)) g[7] = rnd(g[7] + (g[7] > 0 ? -d : d), 4);
}

void duo_calc(char *pane, const float *st) {
    const float u = 1.5f;   // the 1920x1080 space against st's 720 one
    float d = st[0] * u;
    if (d == 0) { if (st[1] > 1) undo(pane, st[1]); return; }
    float *g = (float *)(pane + 0x70);
    // a root's global z carries the tag: laid out for the taller screen. Pane::Calculate recomputes a root, and with it everything below, when that is no longer the shape
    // (patches.py, main+0x5930f0). In z, which the 2D does not use, it changes no picture
    if (!parent(pane)) g[11] = tagged(g[11]);
    float gw = fab(f(pane, 0x50) * g[0]), gh = fab(f(pane, 0x54) * g[5]);
    int leaf = *(char *const *)(pane + 0x28) == pane + 0x20;   // no children: a stretch is not inherited
    // a full-screen background (as wide as the screen, centred, at least 810 tall), or a piece as tall as the 16:9 space at any width (the pause menu's side frames,
    // P_FrameLCore_00 228 x 1080 at x -960; the map's layer tab, P_TabBase_00 300 x 1080): stretched to the taller screen
    if (fab(g[7]) < 60 && gh <= st[6] * u && ((gw >= st[4] * u && fab(g[3]) < 60 && gh >= 810) || gh >= 1076)) {
        // once per computation, as a move: the y scale's low bits carry the same tag. A Capture pane (flags +0x58 bit 6, its matrix kept) is reached again without
        // one, and was stretched each time until it passed the tallest (the ability wheel's C_CaptureBG_00 at k cubed)
        // A Capture pane with children draws them captured at its own size: grown instead (its height, +0x54, tagged the same way), it captures more above and
        // below at the same scale. Stretched, the map's terrain (drawn through N_Capture_00, 2250 x 1080) came out 1.24 times as tall as the pins drawn over it. One
        // without children grabs the frame (the ability wheel's C_CaptureBG_00) and is stretched: grown, its grab missed the picture's bottom. Flags bit 6 is not
        // Capture's alone: a layout's top RootPane has it too, and is left alone. Grown on the Mac: the map's N_Capture_00, C_CaptureMap_00 / _01, N_CaptureSh_00,
        // the inventory's N_CaptureChara_00 and a part's RootPane under them
        if ((pane[0x58] & 0x40) && !leaf && parent(pane)) {
            float *h = (float *)(pane + 0x54);
            if (g[5] != 0 && (bits(*h) & 0x3ff) != 0x2a5) { *h = tagged(*h * (gh < 1080 ? (gh + 2 * d) / gh : st[1])); REC(12); }
            return;
        }
        if (leaf && g[5] != 0 && !stretched(g)) { float k = gh < 1080 ? (gh + 2 * d) / gh : st[1]; g[4] *= k; g[5] = tagged(g[5] * k); g[6] *= k; g[7] *= k; }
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
    if (carries(pane)) return;
    // wholly outside the 16:9 space: a pane waiting off the screen to slide in, not one anchored at the edge. One across the edge moves (the pause menu's top and
    // bottom walls and their glow, P_FrameLLightU_00 1920 x 224 at 542, stayed as a line across the map)
    if (fab(ty) - gh / 2 >= 540) { REC(4); return; }
    for (const char *a = p; a; a = parent(a)) if (carries(a)) { REC(6); return; }   // an ancestor carries the shift (the whole chain: checking only the
    // parent let each level of a widget move once more)
    // nor a row of a list that reaches inside the inner distance: a sibling of the same size on the same side, nearer the middle than 240 and computed (y 0 is a
    // sibling whose matrix is not computed yet: the map's frame walls and the hearts stayed in the band by one), keeps the whole list in the band (not moved, its
    // matrix holds its own place). The rows decide alone otherwise, and a talk's choices split: the rows (N_BtnIn_00 to _05, 60 x 60 under N_BtnNum_00, 78 apart,
    // on the right at 696) from -276 down moved 132 away from those above by the inner rule (Hestu's four; iPhone Duo), and a sixth at -434 by the edge rule (Mac).
    // Children: list head +0x20, each child's link at +8 (next +0x10)
    int n = 0;
    for (const char *l = *(const char *const *)(p + 0x28); l != p + 0x20 && n < 64; l = *(const char *const *)(l + 8), n++) {
        const char *s = l - 8;
        float sy = f(s, 0x8c);
        if (s != pane && f(s, 0x50) == f(pane, 0x50) && f(s, 0x54) == f(pane, 0x54) && sy != 0 && fab(sy) < 240 && (sy > 0) == (ty > 0)) { REC(11); return; }
    }
    g[7] = tagged(ty + (ty > 0 ? d : -d));
    REC(7);
}
