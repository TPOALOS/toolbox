#!/usr/bin/env python3
"""quotecheck - are the quotes in an AI answer really in the sources?

Language models quote documents they were given, and sometimes quote words that are not there. quotecheck takes the passages
in quotation marks (and lines that start with "> ") from an answer and looks for each in the source files: found word for
word, found nearly (a few words differ, with the closest passage shown), or not found. Capital letters, punctuation, line
breaks and typographic quotes do not count. Standard library only. Nothing is sent anywhere.

Exit codes: 0 = every quote was found, 1 = a quote was not found (or only nearly, with --strict), 2 = usage error.
"""
import argparse
import difflib
import json
import os
import re
import sys
import unicodedata

__version__ = "1.0.0"

QUOTES = re.compile(r"\"([^\"\n]{3,}?)\"|“([^”]{3,}?)”|«([^»]{3,}?)»|„([^“”]{3,}?)[“”]|(?<![A-Za-z])'([^'\n]{12,}?)'(?![A-Za-z])|‘([^’]{12,}?)’")
BLOCK = re.compile(r"^[ \t]*>[ \t]?(.+)$", re.M)
WORD = re.compile(r"\w+", re.U)
TEXT_EXT = {".txt", ".md", ".markdown", ".rst", ".html", ".htm", ".csv", ".json", ".xml", ".tex", ".srt", ".vtt", ".log", ".py", ".yaml", ".yml"}
MAX_FILE = 20 * 1024 * 1024


def words(text):
    """Lower-case words without accents, on both sides: tarihî and tarihi, İ, I, ı and i, é and e are the same."""
    t = unicodedata.normalize("NFKD", text.replace("\u0131", "i").replace("\u0130", "I")).casefold()
    return WORD.findall("".join(c for c in t if not unicodedata.combining(c)))


def quotes(answer, min_words=4):
    """Passages in quotation marks and quoted lines, with at least min_words words, each once."""
    found, seen = [], set()
    for m in QUOTES.finditer(answer):
        q = next(g for g in m.groups() if g)
        _add(q.strip(), found, seen, min_words)
    # consecutive quoted lines make one passage
    joined, prev = [], -2
    for m in BLOCK.finditer(answer):
        line_no = answer.count("\n", 0, m.start())
        if line_no == prev + 1 and joined:
            joined[-1] += " " + m.group(1).strip()
        else:
            joined.append(m.group(1).strip())
        prev = line_no
    for q in joined:
        _add(q, found, seen, min_words)
    return found


def _add(q, found, seen, min_words):
    key = tuple(words(q))
    if len(key) >= min_words and key not in seen:
        seen.add(key)
        found.append(q)


class Sources:
    """The words of every source, with an index from each word to where it stands."""

    def __init__(self):
        self.files, self.words, self.where, self.index = [], [], [], {}

    def add(self, name, text):
        lines = text.split("\n")
        f = len(self.files)
        self.files.append(name)
        for n, line in enumerate(lines, 1):
            for w in words(line):
                self.index.setdefault(w, []).append(len(self.words))
                self.words.append(w)
                self.where.append((f, n))

    def find(self, quote, threshold=0.85):
        """-> ("found" | "close" | "missing", score, "file:line", passage)."""
        q = words(quote)
        if not q:
            return "missing", 0.0, "", ""
        # word for word: the rarest word of the quote gives the few places to look at
        rare = min(q, key=lambda w: len(self.index.get(w, ())))
        k = q.index(rare)
        starts = set()
        for p in self.index.get(rare, ()):
            s = p - k
            if self.words[s:s + len(q)] == q and s >= 0:
                return "found", 1.0, self._at(s), " ".join(self.words[s:s + len(q)])
        # nearly: windows of the same length around places where words of the quote stand
        for w in set(q):
            for p in self.index.get(w, ())[:2000]:
                for off in (i for i, x in enumerate(q) if x == w):
                    starts.add(max(0, p - off))
        best, at = 0.0, -1
        for s in starts:
            window = self.words[s:s + len(q) + 2]
            m = difflib.SequenceMatcher(None, q, window, autojunk=False)
            score = 2.0 * sum(b.size for b in m.get_matching_blocks()) / (len(q) + len(window[:len(q)])) if window else 0
            if score > best:
                best, at = score, s
        if at >= 0 and best >= threshold:
            return "close", round(min(best, 0.99), 2), self._at(at), " ".join(self.words[at:at + len(q)])
        return "missing", round(best, 2), self._at(at) if at >= 0 and best >= 0.5 else "", " ".join(self.words[at:at + len(q)]) if at >= 0 and best >= 0.5 else ""

    def _at(self, i):
        f, line = self.where[i]
        return "%s:%d" % (self.files[f], line)


def read_sources(paths):
    s = Sources()
    for p in paths:
        files = []
        if os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs[:] = sorted(d for d in dirs if not d.startswith("."))
                files += [os.path.join(root, n) for n in sorted(names) if os.path.splitext(n)[1].lower() in TEXT_EXT]
        else:
            files.append(p)
        for f in files:
            if os.path.getsize(f) > MAX_FILE:
                sys.stderr.write("quotecheck: skipped %s, larger than 20 MB\n" % f)
                continue
            with open(f, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            if f.lower().endswith((".html", ".htm")):
                text = re.sub(r"(?s)<(script|style).*?</\1>|<[^>]+>", " ", text)
            s.add(f, text)
    if not s.files:
        raise ValueError("no source files")
    return s


def main(argv=None, stdin=None, out=None):
    out = out or sys.stdout
    ap = argparse.ArgumentParser(prog="quotecheck", description="Check that the quotes in an AI answer are really in the sources.")
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("answer", help="the answer (a file, or - for stdin)")
    ap.add_argument("-s", "--source", action="append", required=True, help="a source file or folder (can be repeated)")
    ap.add_argument("--min-words", type=int, default=4, help="shorter quotes are not checked (default 4)")
    ap.add_argument("--threshold", type=float, default=0.85, help="how alike a passage must be to count as nearly found (default 0.85)")
    ap.add_argument("--strict", action="store_true", help="exit 1 also when a quote is only nearly found")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    try:
        if not 0.5 <= a.threshold <= 1:
            raise ValueError("--threshold must be between 0.5 and 1")
        if a.answer == "-":
            answer = (stdin or sys.stdin).read()
        else:
            with open(a.answer, encoding="utf-8", errors="replace") as fh:
                answer = fh.read()
        src = read_sources(a.source)
    except (OSError, ValueError) as exc:
        sys.stderr.write("quotecheck: error: %s\n" % exc)
        return 2
    results = []
    for q in quotes(answer, a.min_words):
        status, score, at, passage = src.find(q, a.threshold)
        results.append({"quote": q, "status": status, "score": score, "at": at, "passage": passage})
    bad = [r for r in results if r["status"] == "missing" or (a.strict and r["status"] == "close")]
    if a.json:
        out.write(json.dumps({"quotes": results, "ok": not bad}, ensure_ascii=False, indent=1) + "\n")
    else:
        mark = {"found": "found  ", "close": "nearly ", "missing": "MISSING"}
        for r in results:
            short = r["quote"] if len(r["quote"]) <= 90 else r["quote"][:87] + "..."
            out.write("%s  “%s”%s\n" % (mark[r["status"]], short, "  (" + r["at"] + ")" if r["at"] else ""))
            if r["status"] != "found" and r["passage"]:
                out.write("         closest: %s  (%.0f%% alike)\n" % (r["passage"], r["score"] * 100))
        n = {k: sum(r["status"] == k for r in results) for k in mark}
        out.write("%d quote(s): %d found, %d nearly, %d missing\n" % (len(results), n["found"], n["close"], n["missing"]) if results else "no quotes found in the answer\n")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
