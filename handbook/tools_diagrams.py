# Generates the handbook's SVG diagrams into src/img. Plain black and grey line drawings.
import math, os
OUT = os.path.join(os.path.dirname(__file__), "src", "img")
FONT = 'font-family="Helvetica, Arial, sans-serif"'
BLACK, GREY, LIGHT = "#111", "#8a8a8a", "#c4c4c4"

def svg(w, h, body):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}">'
            f'<rect width="{w}" height="{h}" fill="white"/>{body}</svg>\n')

def box(x, y, w, h, label, shown, sub=None):
    stroke = BLACK if shown else LIGHT
    dash = "" if shown else ' stroke-dasharray="4 3"'
    col = BLACK if shown else GREY
    s = f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="4" fill="white" stroke="{stroke}" stroke-width="1.5"{dash}/>'
    s += f'<text x="{x+w/2}" y="{y+h/2+5}" text-anchor="middle" font-size="14" fill="{col}" {FONT}>{label}</text>'
    if sub:
        s += f'<text x="{x+w/2}" y="{y+h+16}" text-anchor="middle" font-size="11" fill="{GREY}" {FONT}>{sub}</text>'
    return s

def line(x1, y1, x2, y2, shown=True):
    c = BLACK if shown else LIGHT
    d = "" if shown else ' stroke-dasharray="4 3"'
    return f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{c}" stroke-width="1.5"{d}/>'

def text(x, y, t, size=13, anchor="middle", col=BLACK, weight="normal"):
    return f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-size="{size}" fill="{col}" font-weight="{weight}" {FONT}>{t}</text>'

# 1. The pair: what the chain sees in three cases.
def pair():
    panels = [("Unspent", dict(q=1, E=0, W=0, P=0, K=0), "", ""),
              ("Spent through E", dict(q=1, E=1, W=1, P=1, K=0), "signature and control block", ""),
              ("Spent through W", dict(q=1, E=1, W=1, P=0, K=1), "", "from the signature")]
    b = ""
    for i, (title, s, ps, ks) in enumerate(panels):
        x0 = 20 + i * 260
        b += text(x0 + 115, 22, title, 15, weight="bold")
        b += box(x0 + 75, 40, 80, 32, "q", s["q"])
        b += line(x0 + 115, 72, x0 + 60, 118, s["E"] or s["W"])
        b += line(x0 + 115, 72, x0 + 170, 118, s["E"] or s["W"])
        b += box(x0 + 15, 118, 90, 32, "E leaf", s["E"])
        b += box(x0 + 125, 118, 90, 32, "W leaf", s["W"])
        b += line(x0 + 60, 150, x0 + 60, 188, s["P"])
        b += line(x0 + 170, 150, x0 + 170, 188, s["K"])
        b += box(x0 + 15, 188, 90, 32, "P and gate", s["P"])
        b += box(x0 + 125, 188, 90, 32, "K", s["K"])
        if ps: b += text(x0 + 60, 238, ps, 11, col=GREY)
        if ks: b += text(x0 + 170, 238, ks, 11, col=GREY)
    b += line(30, 270, 60, 270) + text(68, 274, "on the chain", 12, "start")
    b += line(200, 270, 230, 270, False) + text(238, 274, "never on the chain", 12, "start", GREY)
    b += text(30, 296, "q is the 32-byte output. A leaf drawn without its key below it appears only as a hash.", 12, "start", GREY)
    return svg(800, 310, b)

# 2. One hash chain.
def chain():
    xs = [40, 130, 220, 340, 430, 520, 640]
    labels = ["x₀", "x₁", "…", "x_d", "x_d+1", "…", "x₂₅₅"]
    shown = [False, False, None, True, False, None, True]
    b = ""
    for i, x in enumerate(xs):
        if labels[i] == "…":
            b += text(x, 69, "…", 18, col=GREY)
            continue
        c = BLACK if shown[i] else GREY
        sw = 2.5 if shown[i] else 1.5
        b += f'<circle cx="{x}" cy="64" r="24" fill="white" stroke="{c}" stroke-width="{sw}"/>'
        lab = labels[i].replace("x_d+1", "x<tspan font-size=\"10\" dy=\"4\">d+1</tspan>").replace("x_d", "x<tspan font-size=\"10\" dy=\"4\">d</tspan>")
        b += f'<text x="{x}" y="69" text-anchor="middle" font-size="15" fill="{c}" {FONT}>{lab}</text>'
    for i in range(len(xs) - 1):
        a, z = xs[i] + 26, xs[i + 1] - 26
        if labels[i] == "…" or labels[i + 1] == "…":
            a, z = (xs[i] + 26, xs[i + 1] - 14) if labels[i + 1] == "…" else (xs[i] + 14, xs[i + 1] - 26)
        b += f'<line x1="{a}" y1="64" x2="{z-6}" y2="64" stroke="{GREY}" stroke-width="1.5"/>'
        b += f'<path d="M{z-6},59 L{z},64 L{z-6},69 z" fill="{GREY}"/>'
    b += text(40, 112, "secret", 12, col=GREY)
    b += text(340, 112, "revealed to sign digit d", 12)
    b += text(640, 112, "public chain end", 12)
    b += line(340, 135, 640, 135) + line(340, 130, 340, 140) + line(640, 130, 640, 140)
    b += text(490, 156, "the verifier hashes 255 − d more times and must land on the chain end", 12)
    b += text(340, 30, "each arrow is one hash", 12, col=GREY)
    return svg(690, 172, b)

# 3. Point addition on y² = x³ + 7 over the reals.
def curve():
    W, H, sx, sy, ox, oy = 520, 380, 70, 26, 170, 190
    X = lambda x: ox + sx * x
    Y = lambda y: oy - sy * y
    x0 = -(7 ** (1 / 3))
    pts = [x0 + (3.45 - x0) * (t / 400) ** 2 for t in range(401)]
    up = [(X(x), Y(math.sqrt(max(x ** 3 + 7, 0)))) for x in pts]
    dn = [(X(x), Y(-math.sqrt(max(x ** 3 + 7, 0)))) for x in pts]
    path = "M" + " L".join(f"{a:.1f},{c:.1f}" for a, c in reversed(dn)) + " L" + " L".join(f"{a:.1f},{c:.1f}" for a, c in up)
    b = line(10, oy, W - 10, oy, True).replace(BLACK, LIGHT) + line(ox, 8, ox, H - 8, True).replace(BLACK, LIGHT)
    b += f'<path d="{path}" fill="none" stroke="{BLACK}" stroke-width="2"/>'
    p = (-1.7, math.sqrt(-1.7 ** 3 + 7)); q = (-0.5, math.sqrt(-0.5 ** 3 + 7))
    m = (q[1] - p[1]) / (q[0] - p[0]); x3 = m * m - p[0] - q[0]; y3 = p[1] + m * (x3 - p[0])
    b += f'<line x1="{X(-1.95)}" y1="{Y(p[1]+m*(-1.95-p[0]))}" x2="{X(3.4)}" y2="{Y(p[1]+m*(3.4-p[0]))}" stroke="{GREY}" stroke-width="1.5"/>'
    b += f'<line x1="{X(x3)}" y1="{Y(y3)}" x2="{X(x3)}" y2="{Y(-y3)}" stroke="{GREY}" stroke-width="1.5" stroke-dasharray="5 4"/>'
    for (x, y), lab, dx, dy in [(p, "P", -16, -8), (q, "Q", -6, -12), ((x3, y3), "", 0, 0), ((x3, -y3), "P + Q", -48, 5)]:
        fill = BLACK if lab else "white"
        b += f'<circle cx="{X(x):.1f}" cy="{Y(y):.1f}" r="5" fill="{fill}" stroke="{BLACK}" stroke-width="1.5"/>'
        if lab: b += text(X(x) + dx, Y(y) + dy, lab, 14, "middle", weight="bold")
    b += text(X(x3) + 14, Y(y3) + 22, "third point on the line", 11, "start", GREY)
    b += text(X(x3) + 10, Y(0) - 8, "reflect", 11, "start", GREY)
    b += text(16, 24, "y² = x³ + 7", 14, "start")
    return svg(W, H, b)

# 4. A key tree spend, h = 3, key j = 5.
def tree():
    W = 640
    leafx = [40 + i * 80 for i in range(8)]
    lv = {0: (leafx, 230)}
    xs = leafx
    for l in range(1, 4):
        xs = [(xs[2 * i] + xs[2 * i + 1]) / 2 for i in range(len(xs) // 2)]
        lv[l] = (xs, 230 - 60 * l)
    j = 5
    onpath = {l: j >> l for l in range(4)}
    sib = {l: (j >> l) ^ 1 for l in range(3)}
    b = ""
    for l in range(1, 4):
        xs, y = lv[l]; cx, cy = lv[l - 1]
        for i, x in enumerate(xs):
            for c in (2 * i, 2 * i + 1):
                act = onpath[l] == i and (onpath[l - 1] == c or sib[l - 1] == c)
                b += line(x, y + 14, cx[c], cy - 14, act) if act else f'<line x1="{x}" y1="{y+14}" x2="{cx[c]}" y2="{cy-14}" stroke="{LIGHT}" stroke-width="1.2"/>'
    for l in range(4):
        xs, y = lv[l]
        for i, x in enumerate(xs):
            if onpath[l] == i:
                b += f'<rect x="{x-26}" y="{y-14}" width="52" height="28" rx="4" fill="white" stroke="{BLACK}" stroke-width="2.5"/>'
                lab = f"key {j}" if l == 0 else ("top" if l == 3 else "")
                b += text(x, y + 5, lab, 12)
            elif l < 3 and sib[l] == i:
                b += f'<rect x="{x-26}" y="{y-14}" width="52" height="28" rx="4" fill="#e6e6e6" stroke="{BLACK}" stroke-width="1.5"/>'
                b += text(x, y + 5, f"N{l+1}", 12)
            else:
                b += f'<rect x="{x-26}" y="{y-14}" width="52" height="28" rx="4" fill="white" stroke="{LIGHT}" stroke-width="1.2" stroke-dasharray="4 3"/>'
                if l == 0: b += text(x, y + 5, f"key {i}", 11, col=GREY)
    b += f'<rect x="40" y="276" width="22" height="16" rx="3" fill="white" stroke="{BLACK}" stroke-width="2.5"/>' + text(70, 289, "recomputed by the node from the signature", 12, "start")
    b += f'<rect x="40" y="300" width="22" height="16" rx="3" fill="#e6e6e6" stroke="{BLACK}" stroke-width="1.5"/>' + text(70, 313, "carried in the spend's path, 16 bytes each", 12, "start")
    b += f'<rect x="40" y="324" width="22" height="16" rx="3" fill="white" stroke="{LIGHT}" stroke-dasharray="4 3"/>' + text(70, 337, "never shown", 12, "start", GREY)
    return svg(W, 352, b)

for name, fn in [("pair", pair), ("chain", chain), ("curve", curve), ("tree", tree)]:
    with open(os.path.join(OUT, name + ".svg"), "w") as f:
        f.write(fn())
print("ok")
