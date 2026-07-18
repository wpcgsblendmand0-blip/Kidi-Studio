import re
from pathlib import Path

base = Path(__file__).resolve().parent
content = (base / "main.py").read_text(encoding="utf-8")
frontend = (base / "_new_frontend.html").read_text(encoding="utf-8")

marker_start = 'FRONTEND_HTML = """'
start = content.index(marker_start)
end = content.index('"""', start + len(marker_start)) + 3

new_content = content[:start] + marker_start + frontend + '"""' + content[end:]
(base / "main.py").write_text(new_content, encoding="utf-8")
print("Done. Old len:", len(content), "New len:", len(new_content))
