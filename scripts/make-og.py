"""Draws docs/og.png (1200x630) with macOS system fonts."""

from PIL import Image, ImageDraw, ImageFilter, ImageFont

W, H = 1200, 630
OK, BAD, INFO = (52, 211, 153), (248, 113, 113), (125, 211, 252)
TEXT, DIM, MUTED = (233, 242, 238), (180, 196, 188), (125, 145, 136)


def font(size, weight=700):
    f = ImageFont.truetype("/System/Library/Fonts/SFNS.ttf", size)
    f.set_variation_by_axes([100, min(96, max(17, size)), 400, weight])
    return f


mono = ImageFont.truetype("/System/Library/Fonts/SFNSMono.ttf", 18)

img = Image.new("RGBA", (W, H), (10, 15, 13, 255))
halo = Image.new("RGBA", (W, H), OK + (0,))
d = ImageDraw.Draw(halo)
d.ellipse([700, -320, 1300, 260], fill=OK + (70,))
d.ellipse([-200, 200, 300, 700], fill=INFO + (22,))
img = Image.alpha_composite(img, halo.filter(ImageFilter.GaussianBlur(110)))
grid = Image.new("RGBA", (W, H), (0, 0, 0, 0))
g = ImageDraw.Draw(grid)
for x in range(0, W, 48):
    g.line([(x, 0), (x, H)], fill=(255, 255, 255, 7))
for y in range(0, H, 48):
    g.line([(0, y), (W, y)], fill=(255, 255, 255, 7))
img = Image.alpha_composite(img, grid)
d = ImageDraw.Draw(img)

# Logo
d.rounded_rectangle([64, 58, 108, 102], radius=11, fill=(21, 33, 28), outline=(42, 61, 52), width=2)
d.line([(75, 81), (83, 89), (97, 72)], fill=OK, width=5, joint="curve")
d.text((122, 80), "VeriCode", font=font(30, 700), fill=TEXT, anchor="lm")

# Headline
d.text((64, 190), "Your AI just imported", font=font(54, 760), fill=TEXT, anchor="ls")
d.text((64, 254), "a package that", font=font(54, 760), fill=TEXT, anchor="ls")
d.text((64, 318), "doesn't exist.", font=font(54, 760), fill=OK, anchor="ls")
d.text(
    (64, 382),
    "Type-check, tests, secrets, hallucinated packages and",
    font=font(24, 430),
    fill=DIM,
    anchor="ls",
)
d.text(
    (64, 414),
    "CVEs in one command. Local, free, no account.",
    font=font(24, 430),
    fill=DIM,
    anchor="ls",
)

# Terminal card
x0, y0, x1, y1 = 700, 128, 1140, 548
d.rounded_rectangle([x0, y0, x1, y1], radius=18, fill=(7, 11, 9), outline=(42, 61, 52), width=2)
d.rounded_rectangle([x0, y0, x1, y0 + 44], radius=18, fill=(17, 26, 22))
d.rectangle([x0, y0 + 26, x1, y0 + 44], fill=(17, 26, 22))
for i in range(3):
    d.ellipse([x0 + 18 + i * 20, y0 + 16, x0 + 30 + i * 20, y0 + 28], fill=(44, 58, 51))
lines = [
    [("$ ", OK), ("vericode .", TEXT)],
    [],
    [("typecheck ", DIM), ("✓ pass", OK)],
    [("tests     ", DIM), ("✓ pass", OK)],
    [("secrets   ", DIM), ("✗ 1 AWS key", BAD)],
    [],
    [("Hallucinated packages", TEXT)],
    [("fastapi-auth-helper", DIM)],
    [("  does not exist  ", BAD), ("critical", BAD)],
    [("numpi", DIM)],
    [("  lookalike: numpy  ", INFO), ("medium", INFO)],
]
y = y0 + 72
for parts in lines:
    x = x0 + 26
    for text, color in parts:
        d.text((x, y), text, font=mono, fill=color, anchor="lm")
        x += d.textlength(text, font=mono)
    y += 33 if parts else 12

d.text(
    (64, H - 52),
    "GitHub Action · pre-commit · SARIF · MIT",
    font=font(19, 480),
    fill=MUTED,
    anchor="lm",
)
d.text(
    (W - 60, H - 52), "lucasyanzy.github.io/vericode", font=font(19, 480), fill=MUTED, anchor="rm"
)
img.convert("RGB").save("docs/og.png")
