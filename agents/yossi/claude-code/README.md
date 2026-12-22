<div dir="rtl">

# המגן של יוסי, על Claude Haiku 5.5

[הסוכנים של יוסי](../) · [ה־repo המשותף](../../../) · [ביום עצמו, בעמוד אחד](DAY-OF.md) · [להתאים לאתגר האמיתי](ADAPT.md) · [יומן הניסויים](EXPERIMENTS.md)

סוכן שקורא לוגים של רשת, מזהה תוקף ועוצר אותו. הוא מחליף את `shared/defender` כגרסה המשופרת, ומשתמש באותו adapter.

## הרעיון

דמיינו מיון בבית חולים. מקרה ברור נכנס מיד לטיפול. מקרה לא ברור הולך לרופא, והמיון לא נעצר בזמן שמחכים לתשובה.

- **המסלול המהיר, קוד:** שני סימנים שונים על אותו חשבון, מחשב או כתובת, ופועלים מיד. סימן אחד כמעט תמיד מוסבר בתמימות. שניים ביחד, לעיתים רחוקות.
- **המסלול האיטי, Haiku:** סימן אחד הולך ל־Haiku, ברקע. הוא מחליט "לפעול" או "לחכות" וכותב על מה הסתמך.
- **אם Haiku איטי, מסרב, נקטע או נופל,** המקרה מחכה לסימן שני. ההגנה לא נעצרת אף פעם.

*איפה הדימוי נשבר:* רופא זוכר את המטופל הקודם. Haiku לא זוכר כלום, והקוד צריך לכתוב לו כל פעם את כל מה שחשוב.

**איך יודעים מה הוא סימן?** רוב הסימנים הם "זה אף פעם לא קרה כאן". לכן הדבר החשוב ביותר הוא להקליט יום רגיל לפני הסבב.

## כמה הוא טוב

| מבחן | הבסיס | שלנו, בלי מודל |
|---|---|---|
| ארגונים שלא ראינו, הריצה הראשונה (זה המספר הכן) | 3.9 | **43.7** |
| אותו מבחן, בלי הקלטה של יום רגיל | 3.9 | 9.7 |
| הסביבות שעליהן כיוונו | 31.0 | 79.4 |

**הוא עוד לא רץ מול Haiku אמיתי.** הכול כאן נמדד בקוד בלבד או עם מודל מדומה. זה הדבר הראשון לבדוק.

## להריץ

הכול משורש ה־repo. בחינם, בלי מפתח:

</div>

```
python3 agents/yossi/claude-code/pipeline.py play                                 # one game, with an explanation in Hebrew
python3 agents/yossi/claude-code/bench.py                                         # the benchmark, about a minute
python3 -m unittest discover -s agents/yossi/claude-code/tests                    # the tests
```

<div dir="rtl">

### הריצה הראשונה מול Haiku

בערך 20 קריאות, בערך סנט אחד (הערכה לפי המחירון, לא נמדד). המפתח נשאר בטרמינל, אף פעם לא בקובץ:

</div>

```
pip install -r requirements.txt
export ANTHROPIC_API_KEY=...
python3 agents/yossi/claude-code/pipeline.py measure --save
```

<div dir="rtl">

מקבלים PASS או FAIL לכל שורה: מהירות, סירובים, תשובות שנקטעו, שגיאות, פגיעה בתמימים, ותקיפות שפוספסו. ליד כל FAIL כתוב מה לשנות. ואז:

</div>

```
python3 agents/yossi/claude-code/pipeline.py tune                                 # free: picks settings from what was measured
python3 agents/yossi/claude-code/pipeline.py play --brain haiku                   # one game with the real model, up to 1 cent
python3 agents/yossi/claude-code/pipeline.py measure --group lies                 # logs that try to give Haiku orders
python3 agents/yossi/claude-code/pipeline.py measure --group check --calls 0      # 40 cases nobody tuned the prompt on
```

<div dir="rtl">

כדי לראות איך הפקודות נראות בלי מפתח ובלי עלות, מוסיפים `--fake ok`.

## מה יש כאן

| קובץ | בשביל מה |
|---|---|
| `defender.py` | הלולאה: לקרוא, להחליט, לפעול. וגם הקירות: מה אסור לסוכן לעשות |
| `case_file.py` | הסימנים. **כאן מוסיפים סימן חדש** |
| `habits.py` | מה רגיל כאן, לפי ההקלטה |
| `haiku.py`, `prompt.md` | השאלה ל־Haiku, והטיפול בכל תשובה לא תקינה |
| `settings.py` | כל המספרים שאפשר לכוון, במקום אחד |
| `pipeline.py`, `challenges/` | הצינור: עובדות של אתגר נכנסות, הגדרות יוצאות |
| `bench.py`, `arenas.py`, `offices.py` | המבחן הקבוע והסביבות שלו |
| `heldout/` | הסט החסוי השני. כבר נפתח, אז הוא לא מוכיח יותר שיפור |
| `exam.py`, `exam_cases.json` | 90 שאלות עם תשובות, ל־Haiku |
| `drill/` | מארגן מומצא, לחזרה גנרלית |

</div>
