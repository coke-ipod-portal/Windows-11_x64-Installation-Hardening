"""README navigation-structure contract (14th increment).

The readability rework moved the table of contents to the top and unified the
exit-code headings, so navigation must stay mechanically consistent:

- every ToC anchor resolves to a real heading (GitHub slug rules);
- every ## section (except the ToC itself) is listed in the ToC, in document
  order, so new sections cannot ship without an entry.

Both checks carry a mutation negative control.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def readme_text():
    return (ROOT / "README.md").read_text(encoding="utf-8")


def strip_code_blocks(text):
    """Drop fenced code blocks so #-comments are never read as headings."""
    return re.sub(r"```.*?```", "", text, flags=re.S)


def github_slug(heading):
    """Conservative GitHub anchor slug: lowercase, drop punctuation (keep
    hyphens/underscores), collapse spaces to hyphens."""
    slug = heading.lower()
    slug = re.sub(r"[^\w\- ]", "", slug)
    slug = re.sub(r" {2,}", " ", slug).strip()
    return slug.replace(" ", "-")


def document_headings(text):
    """[(level, heading, slug)] for ##/### headings outside code fences."""
    out = []
    for match in re.finditer(r"^(#{2,3}) (.+)$", strip_code_blocks(text), re.M):
        level = len(match.group(1))
        heading = match.group(2).strip()
        out.append((level, heading, github_slug(heading)))
    return out


def toc_section(text):
    start = text.find("## Table of contents")
    if start < 0:
        return None
    end = text.find("\n## ", start + 1)
    return text[start:end if end > 0 else len(text)]


class ReadmeNavigationTests(unittest.TestCase):
    def setUp(self):
        self.text = readme_text()
        self.headings = document_headings(self.text)
        self.slugs = {slug for _, _, slug in self.headings}
        self.toc = toc_section(self.text)
        self.assertIsNotNone(self.toc, "README table-of-contents section missing")

    def _toc_links(self, toc):
        return re.findall(r"\]\(#([^)]+)\)", toc)

    def test_toc_anchors_resolve_to_real_headings(self):
        anchors = self._toc_links(self.toc)
        self.assertGreater(len(anchors), 10, "ToC looks truncated")
        broken = [a for a in anchors if a not in self.slugs]
        self.assertEqual([], broken, "ToC anchors with no matching heading: " + ", ".join(broken))
        # Negative control: a mutated anchor must be flagged by the same check.
        mutated = self.toc.replace(anchors[0], "no-such-heading-anchor", 1)
        self.assertNotIn("no-such-heading-anchor", self.slugs)
        self.assertIn("no-such-heading-anchor", self._toc_links(mutated))

    def test_toc_lists_every_h2_section_in_document_order(self):
        doc_h2 = [slug for level, _, slug in self.headings
                  if level == 2 and slug != "table-of-contents"]
        toc_h2 = []
        for line in self.toc.splitlines():
            if line.startswith("  - ["):      # h3 sub-entry
                continue
            match = re.match(r"- \[[^\]]+\]\(#([^)]+)\)", line.strip())
            if match:
                toc_h2.append(match.group(1))
        self.assertEqual(
            doc_h2, toc_h2,
            "ToC top-level entries must match the document's ## sections in order "
            "(missing or reordered: %s)" % [s for s in doc_h2 if s not in toc_h2],
        )
        # Negative control: dropping the first entry must desynchronise the lists.
        mutated_toc_h2 = toc_h2[1:]
        self.assertNotEqual(doc_h2, mutated_toc_h2)


if __name__ == "__main__":
    unittest.main()
