# Builds the tiny brand fonts from the locally installed Noto Serif SC variable font
# (SIL Open Font License 1.1, redistributable when bundled; see webui/assets/fonts/OFL.txt).
#   brand-script-latin.woff Great Vibes (OFL, assets/fonts-src/greatvibes), letters of "Aegis - Clavis" plus the middle dot
# Run: python -I scripts/make-brand-font.py   (needs fonttools; no brotli needed for .woff)
import os
import sys
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer
from fontTools import subset

SRC = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts", "NotoSerifSC-VF.ttf")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(ROOT, "src", "Aeg.Launcher", "webui", "assets", "fonts")
JOBS = [
    ("brand-script-latin.woff", None, "AegisClav \u00b7", os.path.join(ROOT, "assets", "fonts-src", "greatvibes", "GreatVibes-Regular.ttf")),
]

os.makedirs(OUT_DIR, exist_ok=True)
for name, weight, text, src in JOBS:
    font = TTFont(src)
    if weight is not None:
        font = instancer.instantiateVariableFont(font, {"wght": weight})
    opts = subset.Options()
    opts.flavor = "woff"
    opts.layout_features = ["*"]
    opts.name_IDs = ["*"]          # keep copyright / license names (OFL requirement)
    opts.name_languages = ["*"]
    opts.notdef_outline = True
    sub = subset.Subsetter(opts)
    sub.populate(text=text)
    sub.subset(font)
    font.flavor = "woff"
    out = os.path.join(OUT_DIR, name)
    font.save(out)
    print("written", out, os.path.getsize(out), "bytes")
