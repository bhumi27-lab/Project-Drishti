# Explanation scoring rubric (Phase 8)

Score every row of `explanation_sheet.csv` on three criteria, 1 to 5. Score what is written, not what you know
about the attack. The sheet does not say which explanation came from Drishti and which from Sigma-only;
`explanation_key.csv` does, and is opened only after scoring. Each person scores alone; write your name in `rater`.
The blinding is partial: the two kinds of text look different (a rule title and tags, or a written explanation that may
mention "the Sigma hint"), so score each row on its own merits.

| Score | Right technique | Evidence cited | Action justified |
|---|---|---|---|
| 5 | Names the technique the events show, at the right level (sub-technique where there is one) | Points to specific events and fields (process, target, access, command line), and every claim is true | Suggests an action and says why it fits this evidence |
| 3 | Right family, or right but vague | Mentions the evidence in general terms, or one claim is wrong | An action without a reason, or a reason that only partly fits |
| 1 | Wrong technique, or none | No evidence, or the evidence is wrong | No action, or one that does not fit |

Use 2 and 4 for in between. If a row has no explanation ("no alert"), write `n/a`.
Check claims against the events listed in the row. Example of a slip review catches: one explanation said all
seven LSASS events had access `0x1fffff`; record 5577 had `0x1410`. That is an evidence error (score 3 or lower
on "Evidence cited"), even though the technique is right.
