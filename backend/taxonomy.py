"""Fixed placeholder taxonomy — the sanitization boundary.

Categories drawn from Intro.md's spec taxonomy, plus PHONE_NUMBER and
ADDRESS added after reviewing a real Malaysia invoice template (see
Intro.md "Sanitization output format" section for the full list and reasoning).
"""

CATEGORIES = [
    "PASSWORD",
    "API_KEY",
    "ACCOUNT_NUMBER",
    "IBAN",
    "TAX_ID",
    "PROJECT_ID",
    "PERSON_NAME",
    "ORG_NAME",
    "IP_ADDRESS",
    "EMAIL",
    "PHONE_NUMBER",
    "ADDRESS",
    "FINANCE_CONFIDENTIAL",
    "PCI_DSS",
]

# Which pipeline stage is the primary/expected detector for each category.
# Used for documentation/UI display only — actual firing is determined by
# whichever stage's rule matches at runtime (a category can be confirmed by
# more than one stage, e.g. LLM confirms a regex hit).
PRIMARY_STAGE = {
    "PASSWORD": "regex",
    "API_KEY": "regex",
    "ACCOUNT_NUMBER": "regex",
    "IBAN": "regex",
    "TAX_ID": "regex",
    "PROJECT_ID": "llm",
    "PERSON_NAME": "ner",
    "ORG_NAME": "ner",
    "IP_ADDRESS": "regex",
    "EMAIL": "regex",
    "PHONE_NUMBER": "regex",
    "ADDRESS": "ner",
    "FINANCE_CONFIDENTIAL": "llm",
    "PCI_DSS": "regex",
}


def placeholder(category: str, index: int) -> str:
    if category not in CATEGORIES:
        raise ValueError(f"unknown category: {category}")
    return f"{category}_{index}"
