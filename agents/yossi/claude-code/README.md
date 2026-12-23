<div dir="rtl">

# המגן של יוסי, על Claude Haiku 5.5

[הסוכנים של יוסי](../) · [ה־repo המשותף](../../../) · [ביום עצמו, בעמוד אחד](DAY-OF.md) · [להתאים לאתגר האמיתי](ADAPT.md) · [יומן הניסויים](EXPERIMENTS.md)

סוכן שקורא לוגים של רשת, מזהה תוקף ועוצר אותו. הוא מחליף את `shared/defender` כגרסה המשופרת, ומשתמש באותו adapter.

## הרעיון

דמיינו מיון בבית חולים. אחות בודקת כל אחד ומכינה תיק, ורופא מחליט מה עושים. בזמן שהוא חושב, המיון ממשיך לעבוד.

- **הקוד הוא האחות במיון:** קורא את הלוגים, אוסף סימנים על כל חשבון, מחשב וכתובת, ומכין תיק. הוא גם הקיר: יש דברים שהוא לא ייתן לבצע, מה שלא יוחלט.
- **Haiku הוא הרופא:** מחליט על כל פעולה, "לפעול" או "לחכות", וכותב על מה הסתמך. מקרה עם שני סימנים שונים מגיע אליו ראשון, ומסומן כברור.
- **בלי תשובה של Haiku לא קורה כלום.** לכן כמה שאלות נשלחות במקביל, ותשובה שנכשלה נשאלת שוב.

*איפה הדימוי נשבר:* רופא זוכר את המטופל הקודם. Haiku לא זוכר כלום, והקוד צריך לכתוב לו כל פעם את כל מה שחשוב.

**איך יודעים מה הוא סימן?** רוב הסימנים הם "זה אף פעם לא קרה כאן". לכן הדבר החשוב ביותר הוא להקליט יום רגיל לפני הסבב.

## סוכן שני: הסיפורים

נבנה בלילה שלפני האירוע, כי הסוכן הראשון צריך שיתרגמו לו כל לוג. **`story.py` לא מכיר שום שם של שדה.** הוא קורא ימים רגילים, שם לב למה שלא קרה בהם, וקושר אירועים חריגים שחולקים מחשב, חשבון או כתובת. כל סיפור כזה הוא שאלה קצרה אחת ל־Haiku, ו־Haiku מחזיר פעולות. הקוד מבצע רק פעולה על משהו שהופיע בראיות ושעבר סף.

| קובץ | בשביל מה |
|---|---|
| `reader.py` | לומד מה רגיל, ונותן לכל אירוע ציון חריגות עם הסבר במילים |
| `story.py`, `prompt_story.md` | הסיפורים, השאלה ל־Haiku וביצוע ההוראות |
| `connectors.py` | **החלק שכותבים מחדש ביום עצמו:** חיבור לזירה ורשימת הפעולות |
| `live.py` | בזמן אמת: `record`, `prepare`, `play` |
| `rehearse.py` | משחקים לבדיקה, גם מול תוקף שלומד (`--rounds`) |
| `rehearsal/`, `rehearsal2/`, `rehearsal3/` | שלוש זירות שכתבו סוכנים אחרים שלא ראו את המגן. מי שרוצה בדיקה הוגנת קורא רק את `BRIEF.md` |
| `WHAT-THEY-VALUE.md` | מה כנראה חשוב למארגנים |

החזרה המלאה בזמן אמת, בשני טרמינלים:

</div>

```
cd agents/yossi/claude-code
ARENA_TOKEN=x python3 rehearsal/server.py --seed 1 --ordinary --tick-seconds 0.25     # an ordinary day, fast. New seed for each day
ARENA_URL=http://127.0.0.1:8099 ARENA_TOKEN=x python3 live.py record --seconds 0.25
python3 live.py prepare --via claude-code
ARENA_TOKEN=x python3 rehearsal/server.py --seed 50 --memory /tmp/attacker.json       # a round, real speed
ARENA_URL=http://127.0.0.1:8099 ARENA_TOKEN=x python3 live.py play --via claude-code --timeout 60
```

<div dir="rtl">

## כמה הוא טוב

המספרים כאן הם של הסוכן הראשון. של סוכן הסיפורים: [EXPERIMENTS.md](EXPERIMENTS.md), סבב ו.

| מבחן | הבסיס | שלנו, בלי מודל |
|---|---|---|
| ארגונים שלא ראינו, הריצה הראשונה (זה המספר הכן) | 3.9 | **43.7** |
| אותו מבחן, בלי הקלטה של יום רגיל | 3.9 | 9.7 |
| הסביבות שעליהן כיוונו | 31.0 | 79.4 |

**מול Haiku האמיתי (22.12, דרך Claude Code):** על משחקים שלא כיוונו עליהם הוא מוסיף ‎+1.7 נקודות (78.9 ל־80.6, טווח הרעש ±1.8), ועל הסט החסוי 0. זה היה כשהקוד עוד פעל לבד. **כש־Haiku לבד מחליט,** הציון הוא 79 אם הוא עונה תוך צעד אחד ו־72 אם תוך שניים, מול 81 לקוד לבד, על אותם 60 משחקים. **המהירות שלו ב־API עוד לא נמדדה.** הפירוט ב־[EXPERIMENTS.md](EXPERIMENTS.md).

## להריץ

הכול משורש ה־repo. בחינם, בלי מפתח:

</div>

```
python3 agents/yossi/claude-code/pipeline.py play                                 # one game, with an explanation in Hebrew
python3 agents/yossi/claude-code/bench.py                                         # the benchmark, about a minute
python3 -m unittest discover -s agents/yossi/claude-code/tests                    # the tests
```

<div dir="rtl">

### מול Haiku, בלי מפתח

`--via claude-code` שואל את אותו מודל דרך `claude -p`, על חשבון Claude שמחובר במחשב. הדיוק אמיתי. **זמן התגובה לא:** כל קריאה מפעילה תוכנה, ולכן הוא מודפס בנפרד ולא נשמר. `--forced` לא קיים בדרך הזאת.

</div>

```
python3 agents/yossi/claude-code/pipeline.py measure --via claude-code                     # the exam, half a minute
python3 agents/yossi/claude-code/pipeline.py games --via claude-code                       # whole games, with and without Haiku
python3 agents/yossi/claude-code/pipeline.py play --via claude-code --brain haiku --seed 14 --arena hard
```

<div dir="rtl">

**`games` הוא המבחן שקובע.** במבחן השאלות חצי מהמקרים הם תקיפות, ובמשחק רובם תמימים. ולכן `measure` יכול לצאת FAIL כש־Haiku דווקא עוזר.

### מול Haiku, עם מפתח

בערך 20 קריאות, בערך סנט אחד. רק כך מודדים את המהירות. המפתח נשאר בטרמינל, אף פעם לא בקובץ:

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
python3 agents/yossi/claude-code/pipeline.py games --ask all --save               # which actions Haiku is good at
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
