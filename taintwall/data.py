"""Static data: confusable characters and common boilerplate phrases."""

from __future__ import annotations

# A compact subset of Unicode TR39 confusables: Cyrillic / Greek / Armenian
# letters that render like Latin ones. NFKC does not fold these.
CONFUSABLES: dict[str, str] = {
    "а": "a", "в": "b", "е": "e", "ё": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p",
    "с": "c", "т": "t", "у": "y", "х": "x", "і": "i", "ї": "i", "ј": "j", "ѕ": "s", "ԁ": "d",
    "ԛ": "q", "ԝ": "w", "һ": "h", "ӏ": "l", "ɡ": "g", "α": "a", "β": "b", "ε": "e", "η": "n",
    "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ω": "w",
    "օ": "o", "ս": "u", "ց": "g", "ⅼ": "l", "ı": "i",
    # capitals are folded *before* case-folding (Greek capital eta looks like H, its
    # lower-case form like n)
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C",
    "Т": "T", "Х": "X", "Ѕ": "S", "І": "I", "Ј": "J", "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z",
    "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y",
    "Χ": "X",
}

# Phrases that appear in many unrelated documents. Their k-grams are not
# indexed, so a secret note ending in "let me know if you have any questions"
# does not taint every polite e-mail (cf. the boilerplate filter in MOSS).
BOILERPLATE = """
please let me know if you have any questions
let me know if you have any questions
if you have any questions please do not hesitate to contact me
thank you for your time and consideration
looking forward to hearing from you
i hope this email finds you well
i hope this message finds you well
please find attached
please see attached
as discussed in our meeting
best regards
kind regards
thanks in advance
for internal use only
this email and any attachments are confidential and intended solely for the addressee
if you are not the intended recipient please notify the sender immediately
this message contains confidential information
all rights reserved
terms and conditions apply
privacy policy
unsubscribe from this mailing list
click here to unsubscribe
sent from my iphone
the quick brown fox jumps over the lazy dog
lorem ipsum dolor sit amet consectetur adipiscing elit
https www
http www
action items
next steps
meeting notes
agenda for the meeting
happy to help
have a great weekend
""".strip().splitlines()
