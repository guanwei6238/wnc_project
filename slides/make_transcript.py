"""make_transcript.py <報告資料夾>: rebuild 逐字稿.md from slide_implement.md §4. 當場講 and 補充 are copied as written,
so numbers and markers stay identical; the header (everything before "# 一、當場講") is kept from the existing 逐字稿.md.
Written for 20261221_security_gateway_專案進度 (chapter lines below are that deck's)."""
import re, sys, os

d = sys.argv[1]
spec_path, out_path = os.path.join(d, "slide_implement.md"), os.path.join(d, "逐字稿.md")
head = open(out_path, encoding="utf-8").read().split("\n---\n\n# 一、當場講", 1)[0]
spec = open(spec_path, encoding="utf-8").read()
body = spec.split("\n## 4. 每頁規格\n", 1)[1].split("\n## 5. ", 1)[0]
parts = re.split(r"^### (.+)$", body, flags=re.M)[1:]
sections = list(zip(parts[0::2], parts[1::2]))

CHAPTER = {
    "built-in feature": "先講 built-in feature：為什麼做、怎麼做。",
    "效能比較": "接著是在 Pi 上和 feature program 比效能。",
    "代價與下一步": "最後是代價和下一步。",
}
QA = "以上是這次的報告，謝謝，歡迎提問。"


def block(text, start, stops):
    m = re.search(r"^\*\*" + start + r"\*\*\s*$", text, flags=re.M)
    if not m:
        return ""
    rest = text[m.end():]
    ends = [x.start() for s in stops for x in [re.search(r"^\*\*" + s + r"\*\*\s*$", rest, flags=re.M)] if x]
    return rest[: min(ends)].strip() if ends else rest.strip()


live, extra, tail = [], [], ""
for title, text in sections:
    title = title.strip()
    if title == "封面":
        m = re.search(r"^- 當場講：(.+)$", text, flags=re.M)
        live.append(("封面", m.group(1).strip()))
    elif title.startswith("章節頁"):
        name = title.split("　", 1)[1]
        live.append((f"（章節頁）{name}", CHAPTER[name]))
    elif title.startswith("第 "):
        say = block(text, "當場講", ["補充"])
        more = block(text, "補充", [])
        assert say and more, title
        live.append((title, say))
        extra.append((title, more))
    elif title == "Q&A":
        live.append(("Q&A", QA))
    elif title.startswith("講稿補充最後"):
        tail = text.strip()
    else:
        raise SystemExit(f"unknown section: {title}")

out = [head.rstrip(), "", "---", "", "# 一、當場講", ""]
for t, s in live:
    out += [f"## {t}", "", s, ""]
out += ["---", "", "# 二、補充", ""]
for t, s in extra:
    out += [f"## {t}", "", s, ""]
out += ["## 沒有投影片的修改（11/23 之後，被問到再講）", "", tail, ""]
open(out_path, "w", encoding="utf-8").write("\n".join(out))
print(len(live), "live sections,", len(extra), "extra sections")
