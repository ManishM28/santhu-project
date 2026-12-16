import json
import textwrap
from io import BytesIO

from reportlab.lib.pagesizes import A4
from reportlab.pdfgen.canvas import Canvas


def report(data):
    buf = BytesIO()
    c = Canvas(buf, pagesize=A4)

    def page():
        c.setFillColorRGB(0.05, 0.1, 0.2)
        c.rect(0, 760, 600, 90, fill=1)
        c.setFillColorRGB(0, 0.9, 1)
        c.setFont("Helvetica-Bold", 17)
        c.drawString(38, 790, "PhishGuard AI    /    Investigation report")
        c.setFillColorRGB(0.1, 0.2, 0.35)
        c.setFont("Helvetica", 10)
        c.drawString(
            40,
            28,
            "Private    /    " + data["id"] + "     /     " + str(c.getPageNumber()),
        )
        return 728

    y = page()
    for k in (
        "type",
        "time",
        "state",
        "level",
        "score",
        "advice",
        "limits",
        "findings",
        "details",
    ):
        if y < 100:
            c.showPage()
            y = page()
        c.setFont("Helvetica-Bold", 11)
        c.drawString(40, y, k.upper())
        y -= 16
        v = data[k]
        for line in (
            json.dumps(v, indent=2, ensure_ascii=False)
            if isinstance(v, dict)
            else str(v)
        ).splitlines():
            for row in textwrap.wrap(line, 88):
                if y < 55:
                    c.showPage()
                    y = page()
                c.setFont("Courier", 9)
                c.drawString(48, y, row)
                y -= 12
        y -= 10
    c.save()
    return buf.getvalue()
