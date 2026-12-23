#!/usr/bin/env python3
"""Embed gifs/*.gif into airs-gateway-lab.html (between <!--GIFS--> markers) so the page stays a single file."""
import base64, glob, json, os, re
here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
page = os.path.join(here, "airs-gateway-lab.html")
gifs = {os.path.basename(p)[:-4]: base64.b64encode(open(p, "rb").read()).decode() for p in sorted(glob.glob(os.path.join(here, "gifs", "*.gif")))}
html = open(page, encoding="utf-8").read()
block = "<!--GIFS--><script>window.GIFS=" + json.dumps(gifs, separators=(",", ":")) + ";</script><!--/GIFS-->"
html, n = re.subn(r"<!--GIFS-->.*?<!--/GIFS-->", lambda m: block, html, flags=re.S)
assert n == 1, "marker not found"
open(page, "w", encoding="utf-8").write(html)
print(f"embedded {len(gifs)} GIFs, page is now {os.path.getsize(page) // 1024} KB")
