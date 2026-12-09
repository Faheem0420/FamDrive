"""QR code SVG and console helpers powered by segno."""
import io
import sys
import segno


def make_qr_svg(data: str, scale: int = 6) -> str:
    """Return an inline SVG string encoding `data`."""
    qr = segno.make(data, error="m")
    buf = io.BytesIO()
    qr.save(buf, kind="svg", xmldecl=False, scale=scale, border=2, dark="#0f172a", light="#ffffff")
    return buf.getvalue().decode("utf-8")


def make_qr_terminal(data: str) -> str:
    """Return a terminal-printable QR code with an ASCII fallback for cp1252 consoles."""
    qr = segno.make(data, error="m")
    buf = io.StringIO()
    qr.terminal(out=buf, compact=True, border=1)
    rendered = buf.getvalue()
    encoding = sys.stdout.encoding or "utf-8"
    try:
        rendered.encode(encoding)
        return rendered
    except UnicodeEncodeError:
        lines = []
        for row in qr.matrix_iter(border=1):
            lines.append("".join("##" if cell else "  " for cell in row))
        return "\n".join(lines) + "\n"
