<div dir="rtl">

# מפת המודולים

כל מה שקשור להאקתון נמצא ב־repo אחד, `agent-arena-defender`. ה"repos" הפנימיים הם תיקיות רגילות בתוכו, לא repos נפרדים ולא git submodules. הקובץ הזה מפרט כל מודול: איך הוא נקרא, איפה הוא, בשביל מה, איך מריצים, במה הוא תלוי, ואיזה קובץ לפתוח ראשון. הוא נכתב בשביל יוסי, רועי וסוכני הקוד שעובדים איתם.

כל הפקודות רצות משורש ה־repo. כל הקוד ב־Python 3.10 ומעלה, עם הספרייה הסטנדרטית בלבד, חוץ מקריאות ל־Haiku שצריכות `anthropic` (`pip install -r requirements.txt`) ומפתח API במשתנה סביבה.

## בקצרה

| מודול | נתיב | בשביל מה | לפתוח ראשון |
|---|---|---|---|
| שורש ה־repo | `/` | מה ידוע על האירוע, כללי עבודה, צ'קליסט ליום | `HACKATHON.md` |
| חומרי לימוד | `briefing/` | מצגת תדריך, מצגת למידה, מיני קורס | `briefing/mini-course.md` |
| סביבת התרגול | `shared/arena/` | רשת מזויפת עם תוקף, לתרגול בלי עלות | `shared/README.md` |
| הסוכן המשותף | `shared/defender/` | לולאת המגן, הגלאים והחיבור לזירה | `shared/defender/agent.py` |
| prompts | `shared/prompts/` | ההוראות ל־Haiku, גרסה לכל קובץ | `shared/prompts/v2.md` |
| eval | `shared/eval/` | ציון על תרחישים קבועים, להשוואה בין גרסאות | `shared/eval/run_eval.py` |
| תחקיר | `shared/debrief/` | הסבר בעברית אחרי כל ריצה | `shared/debrief/debrief.py` |
| ערכת חיבור מהיר | `shared/connect/` | כתיבת adapter ל־API של המארגנים ביום עצמו | `shared/connect/CONNECT.md` |
| בדיקות | `shared/tests/` | בדיקות שרצות בלי מפתח ובלי עלות | `shared/tests/test_kit.py` |
| מחקר | `research/` | מה כנראה יהיה באתגר, Haiku 5.5, ותכנון סוכנים | `research/agents/README.md` |
| יומן היום | ענף `logbook` | מה ניסינו, מה עבד, מה נכשל ולמה | `AGENTS.md`, בסעיף Messages and logbook |
| הגרסאות של יוסי | `agents/yossi/` | תיקייה לכל כלי פיתוח | `agents/yossi/README.md` |
| הגרסאות של רועי | `agents/roi/` | התיקייה של רועי | `agents/roi/README.md` |
| הביקורות והעיצובים של אלעד | `agents/elad/` | ביקורות הגנה, שכבת אנומליות גנרית ומפרטי בדיקה | `agents/elad/README.md` |
| המגן הגנרי של אלעד | `agents/elad/range-agent/` | אב־טיפוס עצמאי בקובץ אחד (`claude-haiku-5-5`) לשכבת אנומליות התנהגותית גנרית + חבילת בדיקות אופליין | `agents/elad/range-agent/README.md` |

## פירוט

### שורש ה־repo

- **נתיב:** `/`
- **בשביל מה:** נקודת הכניסה. `HACKATHON.md` מרכז מה ידוע על האירוע ומה עדיין שאלה פתוחה. `DAY-OF.md` הוא צ'קליסט ליום עצמו. `comparison.md` הוא טופס להשוואת גרסאות. `AGENTS.md` הוא כללי העבודה לסוכני קוד.
- **איך מריצים:** `sh setup.sh` פעם אחת אחרי clone. הוא מפעיל את סריקת הסודות של Gitleaks לפני כל commit.
- **תלוי ב:** Gitleaks מותקן.
- **לפתוח ראשון:** `HACKATHON.md`.

### חומרי לימוד: `briefing/`

- **בשביל מה:** `briefing.pdf` היא מצגת תדריך על האירוע. `learning-deck.pdf` מסבירה את המושגים ומה המארגנים כנראה מצפים. `mini-course.md` הוא קורס מעשי בתשעה שיעורים, עם פקודות ותוצאות שנמדדו על הסביבה הנוכחית. לכל PDF יש קובץ HTML שממנו הוא נבנה.
- **איך מריצים:** אין מה להריץ, רק לקרוא.
- **לפתוח ראשון:** `briefing/mini-course.md`.

### סביבת התרגול: `shared/arena/`

- **בשביל מה:** רשת קטנה מזויפת עם תוקף שעובר שלבים, לוגים לשאילתה ופעולות הגנה. ארבעה סוגי תוקפים, משרד שקט או עמוס, שעון שממשיך לרוץ בזמן שהסוכן חושב, מחיר על השבתת דברים תמימים, ותוקף שממשיך אחרי פעולה אחת. הכל השערה שלנו, לא חומר של המארגנים.
- **איך מריצים:** דרך הסוכן או ה־eval, למשל `python3 -m shared.defender.agent --seed 3 --attacker slow --busy`.
- **תלוי ב:** כלום מעבר ל־Python.
- **לפתוח ראשון:** `shared/README.md`, ואחריו `shared/arena/sim.py`.

### הסוכן המשותף: `shared/defender/`

- **בשביל מה:** `agent.py` הוא לולאת המגן: לראות, להחליט, לפעול, לזכור. יש לו שני מוחות: `rules` (גלאים קבועים, חינם) ו־`haiku` (המודל, עולה טוקנים). `rules.py` הם הגלאים והסימנים החלשים. `adapter.py` הוא המקום היחיד שמדבר עם העולם: `PracticeAdapter` לסביבת התרגול, ו־`OrganizersAdapter` שנכתוב ביום עצמו.
- **איך מריצים:** `python3 -m shared.defender.agent --seed 3 --attacker slow --debrief`. עם Haiku: אותו דבר עם `--brain haiku`, אחרי שמגדירים `ANTHROPIC_API_KEY` בטרמינל.
- **תלוי ב:** `shared/arena`, `shared/prompts`, ו־`anthropic` רק למוח `haiku`.
- **לפתוח ראשון:** `shared/defender/agent.py`.

### prompts: `shared/prompts/`

- **בשביל מה:** ההוראות הקבועות ל־Haiku. כל גרסה בקובץ משלה (`v1.md`, `v2.md`), ולא עורכים גרסה קיימת, כדי שאפשר יהיה להשוות. `v2.md` היא ברירת המחדל.
- **איך מריצים:** `--prompt v2` לסוכן או ל־eval.
- **לפתוח ראשון:** `shared/prompts/v2.md`.

### eval: `shared/eval/`

- **בשביל מה:** מריץ את הסוכן על 8 תרחישים קבועים (4 תוקפים, משרד שקט ועמוס) ומדפיס טבלת ציונים, עם קנסות ובלי. ככה יודעים אם שינוי שיפר.
- **איך מריצים:** `python3 -m shared.eval.run_eval`. אפשרויות: `--brain none|blind|rules|haiku`, `--delay 0|2|4`, `--seeds 2` להרצה זולה עם Haiku.
- **תלוי ב:** `shared/arena`, `shared/defender`.
- **לפתוח ראשון:** `shared/eval/run_eval.py`.

### תחקיר: `shared/debrief/`

- **בשביל מה:** אחרי כל ריצה, הסבר בעברית פשוטה: מה התוקף עשה, מה הסוכן עשה ומה היה שגוי, איפה פספסנו, ומה לשנות. בסביבת התרגול הוא יודע מה קרה באמת. בזירה הוא רק מתאר.
- **איך מריצים:** `--debrief` לסוכן, או `python3 -m shared.debrief.debrief runs/<ריצה>-record.json`. עם `--model` גם גרסה פשוטה מ־Haiku, בתשלום.
- **תלוי ב:** קובץ הריצה שהסוכן כותב ל־`runs/`.
- **לפתוח ראשון:** `shared/debrief/debrief.py`.

### ערכת חיבור מהיר: `shared/connect/`

- **בשביל מה:** ביום עצמו נקבל API שלא ראינו. כאן יש פרומפט מוכן ל־Claude Code שכותב את ה־adapter מהתיעוד, בדיקה שה־adapter עומד בחוזה, הרצה חיה, ו־API מומצא לתרגול עם פתרון לדוגמה.
- **איך מריצים:** `python3 -m shared.connect.practice.server --attacker slow --busy --tick-seconds 0.3` בטרמינל אחד, ואחר כך `smoke_test` ו־`run_live` כמו שכתוב ב־CONNECT.
- **תלוי ב:** `shared/defender`, ו־`shared/arena` לשרת התרגול.
- **לפתוח ראשון:** `shared/connect/CONNECT.md`.

### בדיקות: `shared/tests/`

- **בשביל מה:** בודקות את הסביבה, הסוכן, התחקיר וערכת החיבור. רצות בלי מפתח ובלי עלות. המסלול של Haiku נבדק עם לקוח מזויף.
- **איך מריצים:** `python3 -m unittest discover -s shared/tests -t .`
- **לפתוח ראשון:** `shared/tests/test_kit.py`.

### מחקר: `research/`

- **בשביל מה:** `challenge.md` מה האתגר כנראה יהיה, ומה סביבת התרגול תופסת נכון ומה לא. `haiku-5-5.md` איך Haiku 5.5 מתנהג כמגן ומה לתקן בסוכן. `agents/` עיצובים של סוכן מגן והניסויים עליהם. המספרים בקבצים נמדדו בזמן כתיבתם, וייתכן שהסביבה השתנתה מאז.
- **איך מריצים:** `python3 research/challenge_check.py` ו־`python3 research/agents/design_check.py` (`--quick` להרצה קצרה). שניהם חינמיים.
- **תלוי ב:** `shared/arena`, `shared/defender`.
- **לפתוח ראשון:** `research/agents/README.md`.

### הגרסאות של יוסי: `agents/yossi/`

תיקייה לכל כלי פיתוח, כדי שכל כלי יעבוד על גרסה משלו בלי לדרוס את האחרות. לכל תיקייה יש `AGENTS.md` עם הכללים לסוכן שעובד בה.

| תת־מודול | נתיב | מצב | לפתוח ראשון |
|---|---|---|---|
| Codex | `agents/yossi/codex/` | ריק, מוכן לעבודה | `AGENTS.md` |
| Antigravity | `agents/yossi/antigravity/` | ריק, מוכן לעבודה | `AGENTS.md` |
| Claude Code | `agents/yossi/claude-code/` | סוכן עובד, עם מבחן קבוע וצינור התאמה לאתגר. נמדד מול Haiku אמיתי דרך Claude Code, המהירות ב־API עוד לא | `README.md` |

הסוכן ב־`claude-code/` משתמש באותו adapter כמו `shared/connect/`. ביום עצמו פותחים את `claude-code/ADAPT.md`, ולמה הוא בנוי כך כתוב ב־`claude-code/EXPERIMENTS.md`.

- **איך מריצים:** כל גרסה מתעדת את ההרצה שלה ב־README בתיקייה שלה. כדאי לבנות על `shared/` ולא להעתיק אותו.
- **תלוי ב:** `shared/` לפי הצורך.

### הגרסאות של רועי: `agents/roi/`

- **בשביל מה:** המקום של רועי לגרסאות המגן שלו, תיקייה לכל גרסה.
- **איך מריצים:** לפי ה־README של כל גרסה.
- **לפתוח ראשון:** `agents/roi/README.md`.
- **הסוכן ליום האירוע:** `agents/roi/range-agent/`, קובץ `agent.py` אחד שרץ מול ה־range. בדיקה בלי range: `python agents/roi/range-agent/test_agent.py`.

### הביקורות והעיצובים של אלעד: `agents/elad/`

- **בשביל מה:** ביקורות עצמאיות של המגנים מול תקיפות שלא נראו עדיין, תכנון שכבת אנומליות התנהגותית גנרית ל־`claude-haiku-5-5`, ואב־טיפוס עצמאי בקובץ אחד (`agents/elad/range-agent/agent.py`) עם חבילת בדיקות אופליין מול 8 משפחות תקיפה לא נצפות (`agents/elad/range-agent/test_agent.py`).
- **איך מריצים:** בדיקות אופליין (ללא מפתח API וללא זירה חיה): `python3 agents/elad/range-agent/test_agent.py -v`. פרטים נוספים ב־`agents/elad/range-agent/README.md`.
- **לפתוח ראשון:** `agents/elad/README.md`, ואחריו `agents/elad/UNSEEN-ATTACKS-AND-ANOMALY-DEFENSE.md` ו־`agents/elad/range-agent/README.md`.

## איך מוסיפים מודול

תיקייה חדשה בתוך ה־repo, עם `README.md` שמסביר בשביל מה היא ואיך מריצים, ושורה חדשה בקובץ הזה. לא יוצרים repo חדש ולא submodule.

</div>
