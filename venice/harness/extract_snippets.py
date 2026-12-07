"""Extract code blocks from the saved Venice docs HTML (Mintlify/Shiki render).

usage: python3 -I extract_snippets.py <docs.html> <out_dir>

Writes every <pre> block as plain text to <out_dir>/block-NN.txt, and an index.
Text is the concatenated text nodes of the block, with HTML entities decoded.
Nothing is reformatted.
"""
import html.parser
import os
import sys


class PreText(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.depth = 0
        self.buf = []
        self.blocks = []

    def handle_starttag(self, tag, attrs):
        if tag == "pre":
            if self.depth == 0:
                self.buf = []
            self.depth += 1

    def handle_endtag(self, tag):
        if tag == "pre" and self.depth:
            self.depth -= 1
            if self.depth == 0:
                self.blocks.append("".join(self.buf))

    def handle_data(self, data):
        if self.depth:
            self.buf.append(data)


def main():
    src, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    p = PreText()
    with open(src, encoding="utf-8") as f:
        p.feed(f.read())
    with open(os.path.join(out, "index.txt"), "w", encoding="utf-8") as idx:
        for i, b in enumerate(p.blocks):
            name = f"block-{i:02d}.txt"
            with open(os.path.join(out, name), "w", encoding="utf-8") as f:
                f.write(b)
            first = b.strip().splitlines()[0] if b.strip() else ""
            idx.write(f"{name}\t{len(b)} chars\t{first[:90]}\n")
    print(f"{len(p.blocks)} blocks")


if __name__ == "__main__":
    main()
