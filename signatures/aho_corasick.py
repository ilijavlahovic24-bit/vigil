"""
Aho-Corasick multi-pattern matcher.

Finds ALL patterns occurring in the text in O(n + m + z) where:
n = len(text), m = sum(len(patterns)), z = number of matches

Used in NIDS for "fast pattern" optimization: instead of for each
rule, we search the payload linearly, with one AC pass we find the list
rules whose fast pattern occurs in the payload.
"""

from collections import deque
from typing import Iterator, Any


class AhoCorasick:
    def __init__(self):
        self._goto = [{}]      # list[dict[byte -> state_id]]
        self._fail = [0]       # failure link for every state
        self._output = [[]]    # payload-i (rule ids) u state
        self._built = False

    def add(self, pattern: bytes, payload: Any) -> None:
        #Adds a pattern to the trie; the `payload' is returned when the pattern matches.
        state = 0
        for b in pattern:
            if b not in self._goto[state]:
                self._goto[state][b] = len(self._goto)
                self._goto.append({})
                self._fail.append(0)
                self._output.append([])
            state = self._goto[state][b]
        self._output[state].append(payload)

    def build(self) -> None:
        q = deque()
        for _b, nxt in self._goto[0].items():
            q.append(nxt)
            self._fail[nxt] = 0

        while q:
            state = q.popleft()
            for b, nxt in self._goto[state].items():
                f = self._fail[state]
                while f and b not in self._goto[f]:
                    f = self._fail[f]
                self._fail[nxt] = self._goto[f].get(b, 0)
                self._output[nxt].extend(self._output[self._fail[nxt]])
                q.append(nxt)

        self._built = True

    """Yields payloads for all patterns occurring in `text'."""
    def search(self, text: bytes) -> Iterator[Any]:
        if not self._built:
            raise RuntimeError("AhoCorasick: call build() befkre search()")

        state = 0
        for b in text:
            while state and b not in self._goto[state]:
                state = self._fail[state]
            state = self._goto[state].get(b, 0)
            for payload in self._output[state]:
                yield payload