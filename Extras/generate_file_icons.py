"""Generate the Windows file-type icons shipped with Black Hole."""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter


ROOT = Path(__file__).resolve().parents[1]
ICON_DIR = ROOT / "Icons"
SCALE = 4
SIZE = 256
CANVAS = SIZE * SCALE


def point(value):
    return int(value * SCALE)


def canvas():
    return Image.new("RGBA", (CANVAS, CANVAS), (0, 0, 0, 0))


def polygon(draw, points, fill, outline=None, width=1):
    scaled = [(point(x), point(y)) for x, y in points]
    draw.polygon(scaled, fill=fill)
    if outline:
        draw.line(scaled + [scaled[0]], fill=outline, width=point(width), joint="curve")


def ellipse(draw, box, fill, outline=None, width=1):
    draw.ellipse(
        tuple(point(value) for value in box),
        fill=fill,
        outline=outline,
        width=point(width),
    )


def rounded(draw, box, radius, fill, outline=None, width=1):
    draw.rounded_rectangle(
        tuple(point(value) for value in box),
        radius=point(radius),
        fill=fill,
        outline=outline,
        width=point(width),
    )


def line(draw, points, fill, width=1):
    draw.line(
        [(point(x), point(y)) for x, y in points],
        fill=fill,
        width=point(width),
        joint="curve",
    )


def document():
    image = canvas()
    shadow = Image.new("RGBA", image.size, (0, 0, 0, 0))
    shadow_draw = ImageDraw.Draw(shadow)
    shadow_draw.rounded_rectangle(
        (point(57), point(31), point(207), point(231)),
        radius=point(13),
        fill=(26, 43, 68, 70),
    )
    image.alpha_composite(shadow.filter(ImageFilter.GaussianBlur(point(8))))

    draw = ImageDraw.Draw(image)
    polygon(
        draw,
        [(57, 31), (158, 31), (201, 74), (201, 219), (57, 219)],
        (250, 252, 255, 255),
        outline=(193, 205, 220, 255),
        width=1.5,
    )
    polygon(draw, [(158, 32), (158, 74), (200, 74)], (224, 233, 244, 255))
    line(draw, [(158, 32), (158, 74), (200, 74)], (193, 205, 220, 255), 1.5)
    return image


def cylinder_curve(y, depth, x1=81, x2=175):
    points = []
    for step in range(49):
        ratio = step / 48
        x = x1 + (x2 - x1) * ratio
        curve_y = y + depth * (1 - (2 * ratio - 1) ** 2) ** 0.5
        points.append((x, curve_y))
    return points


def database_glyph(image):
    side_mask = Image.new("L", image.size, 0)
    mask_draw = ImageDraw.Draw(side_mask)
    body_outline = [(81, 100), (81, 174)]
    body_outline.extend(cylinder_curve(174, 17, 81, 175))
    body_outline.append((175, 100))
    mask_draw.polygon([(point(x), point(y)) for x, y in body_outline], fill=255)
    image.paste((56, 128, 186, 255), (0, 0), side_mask)

    top_mask = Image.new("L", image.size, 0)
    ImageDraw.Draw(top_mask).ellipse(
        tuple(point(value) for value in (81, 83, 175, 116)),
        fill=255,
    )
    image.paste((91, 174, 222, 255), (0, 0), top_mask)

    draw = ImageDraw.Draw(image)
    outline = (35, 91, 139, 255)
    line(draw, [(81, 100), (81, 174)], outline, 1)
    line(draw, [(175, 100), (175, 174)], outline, 1)
    line(draw, cylinder_curve(174, 17, 81, 175), outline, 1)
    top_edge = [
        (81 + 94 * step / 48, 99.5 - 16.5 * (1 - (2 * step / 48 - 1) ** 2) ** 0.5)
        for step in range(49)
    ]
    line(draw, top_edge, (144, 204, 235, 255), 1.5)
    for y, depth in ((124.5, 16.5), (149.5, 16.5)):
        curve = cylinder_curve(y, depth)
        line(draw, curve, outline, 2)
        line(draw, [(x, y + 2) for x, y in curve], (119, 174, 212, 255), 1)


def database_icon(version_two=False):
    image = document()
    database_glyph(image)
    draw = ImageDraw.Draw(image)

    if version_two:
        # A small green lock badge distinguishes the stronger vault format.
        ellipse(draw, (157, 157, 211, 211), (255, 255, 255, 255))
        ellipse(draw, (161, 161, 207, 207), (16, 145, 117, 255))
        rounded(draw, (173, 179, 195, 197), 4, (246, 255, 252, 255))
        draw.arc(
            (point(177), point(169), point(191), point(190)),
            start=180,
            end=360,
            fill=(246, 255, 252, 255),
            width=point(5),
        )
        ellipse(draw, (183, 185, 187, 189), (16, 145, 117, 255))

    return image.resize((SIZE, SIZE), Image.Resampling.LANCZOS)


def thumbnail(draw, x, y, sky, hill_a, hill_b):
    rounded(draw, (x, y, x + 43, y + 43), 7, sky)
    ellipse(draw, (x + 27, y + 7, x + 35, y + 15), (255, 205, 109, 255))
    polygon(
        draw,
        [(x + 2, y + 31), (x + 15, y + 17), (x + 27, y + 31),
         (x + 34, y + 23), (x + 42, y + 31), (x + 42, y + 41), (x + 2, y + 41)],
        hill_a,
    )
    polygon(
        draw,
        [(x + 2, y + 35), (x + 17, y + 25), (x + 27, y + 34),
         (x + 35, y + 28), (x + 42, y + 35), (x + 42, y + 41), (x + 2, y + 41)],
        hill_b,
    )


def hawking_icon():
    image = document()
    draw = ImageDraw.Draw(image)
    thumbnail(draw, 78, 91, (205, 231, 245, 255), (91, 152, 187, 255), (59, 115, 156, 255))
    thumbnail(draw, 132, 91, (229, 222, 247, 255), (151, 139, 195, 255), (105, 94, 160, 255))
    thumbnail(draw, 78, 145, (218, 241, 228, 255), (111, 171, 132, 255), (73, 132, 98, 255))
    thumbnail(draw, 132, 145, (252, 231, 211, 255), (215, 155, 113, 255), (172, 111, 83, 255))
    return image.resize((SIZE, SIZE), Image.Resampling.LANCZOS)


def save_icon(image, stem):
    ICON_DIR.mkdir(parents=True, exist_ok=True)
    image.save(ICON_DIR / f"{stem}.png", format="PNG", optimize=True)
    image.save(
        ICON_DIR / f"{stem}.ico",
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )


if __name__ == "__main__":
    save_icon(database_icon(False), "Singularity_Icon")
    save_icon(database_icon(True), "Singularity_V2_Icon")
    save_icon(hawking_icon(), "Hawking_Icon")
