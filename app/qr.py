"""QR code SVG (responsive viewBox + ISO border) and terminal rendering helpers powered by segno."""
import io
import sys
import segno


def make_qr_svg(data: str, scale: int = 6) -> str:
    """Return a responsive inline SVG with viewBox and 4-module ISO quiet zone."""
    qr = segno.make(data, error="m")
    buf = io.BytesIO()
    qr.save(
        buf,
        kind="svg",
        xmldecl=False,
        omitsize=True,
        scale=scale,
        border=4,
        dark="#0f172a",
        light="#ffffff",
    )
    return buf.getvalue().decode("utf-8")


def _can_use_utf8_stdout() -> bool:
    encoding = (sys.stdout.encoding or "utf-8").lower()
    if "utf" in encoding:
        return True
    try:
        "\u2580\u2584\u2588".encode(encoding)
        return True
    except UnicodeEncodeError:
        return False


def make_qr_terminal(data: str) -> str:
    """Return a scannable terminal QR code with explicit contrast and 80-column safety."""
    qr = segno.make(data, error="m")
    matrix = [list(row) for row in qr.matrix_iter(border=2)]

    if _can_use_utf8_stdout():
        lines = []
        # Pair 2 rows per terminal line using black foreground (dark=True) on white background
        for r in range(0, len(matrix), 2):
            top = matrix[r]
            bot = matrix[r + 1] if r + 1 < len(matrix) else [0] * len(top)
            chars = []
            for t, b in zip(top, bot):
                if t and b:
                    chars.append("\u2588")
                elif t and not b:
                    chars.append("\u2580")
                elif not t and b:
                    chars.append("\u2584")
                else:
                    chars.append(" ")
            lines.append("  \x1b[47;30m" + "".join(chars) + "\x1b[0m")
        return "\n".join(lines) + "\n"

    width = len(matrix[0]) * 2 if matrix else 0
    if width > 78:
        return "  (QR too wide for this 80-col console font — scan it in the web UI under Phone & Remote)\n"

    lines = ["  " + "".join("  " if cell else "##" for cell in row) for row in matrix]
    return "\n".join(lines) + "\n"
