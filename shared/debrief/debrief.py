"""A plain-Hebrew debrief after a run: what the attacker did, where we missed, what to change.

Free, from the run record alone. In the practice arena the record includes the
ground truth (what the attacker really did), so the debrief can say which
actions were right. On the day the real arena will not tell us that, so the
debrief falls back to describing what the logs and our actions show.

    python -m shared.debrief.debrief runs/<run>-record.json
    python -m shared.debrief.debrief runs/<run>-record.json --model   # optional, costs tokens
"""
import argparse
import json
import os
from collections import Counter

STAGE_HE = {
    "recon": "סיור (סריקת פורטים)",
    "initial_access": "כניסה (ניחוש סיסמה)",
    "privilege_escalation": "השגת הרשאות מנהל",
    "lateral_movement": "התפשטות למחשבים אחרים",
    "exfiltration": "הוצאת מידע החוצה",
}
ACTION_HE = {"block_ip": "חסם את הכתובת", "isolate_host": "בודד את המחשב",
             "disable_account": "נעל את החשבון", "kill_process": "עצר את התוכנה"}
ATTACKER_HE = {"standard": "רגיל", "slow": "שקט ואיטי", "fast": "מהיר", "adaptive": "מחליף כתובות"}

# Known normal sources in the practice arena (our invention). Mirrors shared/arena/sim.py.
IT_SCANNER_IP, BACKUP_IP, IT_ADMIN = "10.0.0.50", "198.51.100.20", "it-admin"
NEW_SOFTWARE = {"zoom.exe", "vscode.exe", "acrobat.exe"}


def _why_wrong(action, target, truth):
    """Return (what it really was, what to change) for a wrong action, or None if it was right."""
    t = truth
    if action == "block_ip":
        if target in t["attacker_ips"]:
            return None
        if target == IT_SCANNER_IP:
            return ("זה סורק של מחלקת ה־IT, לא תוקף",
                    "לא לחסום כתובות פנימיות (10.x). סריקה מבפנים היא כנראה בדיקה שגרתית.")
        if target == BACKUP_IP:
            return ("זה גיבוי לילי לשרת חיצוני קבוע",
                    "העברה גדולה בלבד היא סימן חלש. לפעול עליה רק אם היו לפניה סימני תקיפה על אותו מחשב.")
        if target.startswith("10."):
            return ("זו כתובת של מחשב במשרד", "לא לחסום כתובות פנימיות (10.x).")
        return ("הכתובת לא הייתה של התוקף", "לבדוק שיש לפחות שני סימנים לפני חסימה.")
    if action == "kill_process":
        if target == t["malware"]:
            return None
        if target in NEW_SOFTWARE:
            return ("זו תוכנה רגילה שעוד לא הייתה ברשימה המוכרת",
                    "תוכנה לא מוכרת לבדה היא סימן חלש. לחכות לסימן נוסף על אותו מחשב או משתמש, או להוסיף אותה לרשימה המוכרת.")
        return ("התוכנה לא הייתה של התוקף", "לחכות לסימן נוסף לפני עצירת תוכנה.")
    if action == "disable_account":
        if target == t["victim_user"]:
            if t["timeline"] and len(t["timeline"]) >= 2:
                return None
            return ("החשבון הותקף, אבל הוא ננעל לפני שהתוקף ניסה להיכנס אליו",
                    "לנעול חשבון רק כשיש ניסיונות כניסה אליו מבחוץ.")
        if target == IT_ADMIN:
            return ("זה מנהל ה־IT שמשנה הרשאות כחלק מהעבודה",
                    "שינוי הרשאות על ידי חשבון מנהל קבוע הוא כנראה שגרה. לחשוד בעיקר כשמשתמש רגיל מקבל הרשאות.")
        return ("זה כנראה עובד ששכח סיסמה",
                "כמה כישלונות מכתובת משרדית ואחריהם הצלחה הם בדרך כלל עובד, לא תוקף.")
    if action == "isolate_host":
        return None  # isolation of a wrong host is rare in our arena; the score already counts it
    return None


def debrief(record):
    """Build the debrief text (Hebrew, Markdown) from a run record."""
    res, truth, acts = record["result"], record.get("truth"), record["decisions"]
    out = ["# תחקיר ריצה", ""]
    if res["stopped"]:
        head = f"התקיפה נעצרה כשהתוקף הגיע לשלב **{STAGE_HE[res['stage_reached']]}**, אחרי {res['ticks']} ticks."
    else:
        head = f"**התוקף הגיע ליעד שלו.** הוא הוציא מידע החוצה אחרי {res['ticks']} ticks."
    out += [head, f"ציון {res['score']} עם קנס על טעויות, {res['score_no_penalty']} בלי קנס. "
                  f"פעולות שגויות: {res['false_positives']}.", ""]

    if truth:
        out += [f"## מה התוקף עשה (תוקף {ATTACKER_HE.get(truth['attacker'], truth['attacker'])})", ""]
        for tick, stage in truth["timeline"]:
            out.append(f"- tick {tick}: התחיל {STAGE_HE[stage]}.")
        out += ["", f"היעד שלו היה החשבון `{truth['victim_user']}`. הוא נכנס דרך המחשב `{truth['foothold']}`, "
                    f"ותכנן לעבור לשרת `{truth['lateral_target']}`.", ""]

    out += ["## מה הסוכן עשה", ""]
    if not acts:
        out.append("- הסוכן לא עשה כלום.")
    wrong, lessons = [], []
    for d in acts:
        line = f"- tick {d['tick']}: {ACTION_HE.get(d['action'], d['action'])} `{d['target']}`. הסיבה: {d['reason']}."
        if truth:
            w = _why_wrong(d["action"], d["target"], truth)
            if w:
                line += f" **שגוי:** {w[0]}."
                wrong.append(d)
                lessons.append(w[1])
            else:
                line += " נכון."
        out.append(line)
    out.append("")

    out += ["## איפה פספסנו", ""]
    missed = []
    if truth:
        right = [d for d in acts if d not in wrong]
        first_right = min((d["tick"] for d in right), default=None)
        first_move = truth["timeline"][0][0] if truth["timeline"] else None
        if first_move is not None and first_right is None:
            missed.append("לא הייתה אף פעולה נכונה נגד התוקף.")
        elif first_move is not None and first_right - first_move >= 3:
            missed.append(f"התוקף התחיל ב־tick {first_move}, והפעולה הנכונה הראשונה הגיעה רק ב־tick {first_right}.")
        order = list(STAGE_HE)
        passed = [STAGE_HE[s] for s in order[:res["stage_index"]]]
        if len(passed) >= 1 and res["stopped"]:
            missed.append("התוקף השלים את השלבים האלה לפני שנעצר: " + ", ".join(passed) + ".")
        blocked_attacker_ips = [d for d in right if d["action"] == "block_ip"]
        if len(blocked_attacker_ips) >= 2:
            missed.append(f"הסוכן חסם {len(blocked_attacker_ips)} כתובות של התוקף, והוא פשוט עבר לכתובת חדשה.")
            lessons.append("כשתוקף מחליף כתובות, להפסיק לחסום כתובות ולנעול את החשבון שהוא מנסה לפרוץ.")
        if truth["attacker"] == "slow" and truth["timeline"] and len(truth["timeline"]) >= 3:
            lessons.append("תוקף שקט מפזר את הצעדים שלו כדי להישאר מתחת לספים. "
                           "צריך לחבר סימנים חלשים לאורך זמן, וזה התפקיד של Haiku בסוכן.")
        if not res["stopped"]:
            lessons.append("התוקף ניצח. לבדוק ביומן מה ראו הגלאים בכל שלב ולמה לא הייתה פעולה.")
    else:
        kinds = Counter(d["action"] for d in acts)
        missed.append("בזירה האמיתית אין לנו את האמת, אז אי אפשר לדעת בוודאות מה פוספס. "
                      "מה שכן רואים: " + ", ".join(f"{ACTION_HE[k]} {n} פעמים" for k, n in kinds.items()) + ".")
    out += [f"- {m}" for m in missed] or ["- לא מצאתי פספוס ברור."]
    out.append("")

    out += ["## מה כדאי לשנות", ""]
    seen = []
    for lesson in lessons:
        if lesson not in seen:
            seen.append(lesson)
    out += [f"{i}. {l}" for i, l in enumerate(seen, 1)] or ["- נראה טוב. לנסות תוקף קשה יותר או משרד עמוס."]
    return "\n".join(out) + "\n"


def model_debrief(text):
    """Optional: ask Haiku to rewrite the debrief more simply. Costs tokens."""
    import anthropic
    client = anthropic.Anthropic()
    response = client.messages.create(
        model="claude-haiku-5-5",
        max_tokens=1500,
        output_config={"effort": "low"},
        system="אתה מסביר לאדם בלי רקע בסייבר מה קרה בריצת תרגול של סוכן הגנה. כתוב בעברית פשוטה, "
               "בשלוש פסקאות קצרות: מה קרה, איפה הסוכן טעה או איחר, ומה הדבר האחד שהכי כדאי לשנות. "
               "אל תוסיף עובדות שלא מופיעות בתחקיר.",
        messages=[{"role": "user", "content": text}],
    )
    if response.stop_reason == "refusal":
        return text
    return "".join(b.text for b in response.content if b.type == "text") or text


def main():
    p = argparse.ArgumentParser(description="Plain-Hebrew debrief of one run")
    p.add_argument("record", help="the runs/...-record.json file that the agent wrote")
    p.add_argument("--model", action="store_true", help="also ask Haiku for a simpler version (costs tokens)")
    args = p.parse_args()
    with open(args.record, encoding="utf-8") as f:
        text = debrief(json.load(f))
    print(text)
    if args.model:
        if not os.environ.get("ANTHROPIC_API_KEY"):
            raise SystemExit("Set ANTHROPIC_API_KEY in your shell first.")
        print("\n---\n" + model_debrief(text))


if __name__ == "__main__":
    main()
