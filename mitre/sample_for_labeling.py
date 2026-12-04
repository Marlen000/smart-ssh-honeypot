"""Draw 100 random sessions (seed 42) into a CSV template for manual labeling by both students.

python -m mitre.sample_for_labeling  -> data/labels/to_label.csv
Each student fills his own column (annotator_1 / annotator_2) independently, then `gold` is agreed.
"""
from __future__ import annotations

from common.config import DATA_DIR
from common.db import connect, read_df


def main(n: int = 100) -> None:
    conn = connect()
    df = read_df(conn, "SELECT session, commands_norm FROM sessions WHERE login_success AND n_commands > 0")
    sample = df.sample(n=min(n, len(df)), random_state=42)
    sample["annotator_1"] = ""
    sample["annotator_2"] = ""
    sample["gold"] = ""
    out = DATA_DIR / "labels" / "to_label.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    sample.to_csv(out, index=False)
    print(f"{len(sample)} sessions -> {out}")


if __name__ == "__main__":
    main()
