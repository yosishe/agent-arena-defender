<div dir="rtl">

# להתאים את הסוכן לאתגר האמיתי

המדריך לשעתיים הראשונות מהרגע שהאתגר נחשף, ואז עד הסבב האחרון. כל שלב מסתיים במשהו שעובד, כך שאפשר לעצור בכל נקודה ועדיין להיכנס לסבב עם סוכן.

## הרעיון: מה בעצם מכווננים

דמיינו רופא טוב שמגיע לבית חולים חדש. הוא לא לומד רפואה מחדש. הוא לומד מה כאן נחשב רגיל, אילו פעולות מותרות, ועל מה נמדדים. **המבנה של הסוכן נשאר, והעובדות סביבו מתחלפות.**
*איפה הדימוי נשבר:* רופא צובר ניסיון ממקרה למקרה. Haiku מתחיל כל שאלה מאפס, ויודע רק מה שהקוד כתב לו.

**למה לא fine-tuning?** Fine-tuning הוא אימון נוסף שמשנה את המודל עצמו. ל־Haiku 5.5 זה לא זמין (נבדק ב־22.12, פירוט ב־[haiku-5-5.md](../../../research/haiku-5-5.md)), והאירוע מחייב לרוץ על `claude-haiku-5-5` כמו שהוא. גם אם היה זמין, הוא היה דורש מאות דוגמאות מתויגות ושעות. מה שכן אפשר לשנות תוך דקות, לפי סדר ההשפעה שמדדנו:

| מה משנים | איפה | כמה זה שווה אצלנו |
|---|---|---|
| הקלטה של יום רגיל, כדי שהסוכן ידע מה חדש | `pipeline.py record` | 44 מול 10 נקודות במבחן החסוי |
| עובדות האתגר: ניקוד, פעולות, שעון | `challenges/real/challenge.json` | עד 13 נקודות, תלוי כמה הניקוד שונה |
| סוגי הסימנים שהקוד מחפש | `case_file.py` | תלוי מה חסר. כאן חוסר אחד יכול להפיל הכול |
| ההנחיות ל־Haiku | `prompt.md` | עד כ־5 נקודות אם הוא מדויק ומהיר, ומינוס אם לא |

המספרים מסימולציות שלנו. הסדר חשוב יותר מהגודל.

## שעתיים ראשונות

| דקות | מה עושים | איך יודעים שסיימתם |
|---|---|---|
| 0 עד 15 | קוראים, שואלים, ממלאים את קובץ האתגר | `check` אומר שהקובץ שלם |
| 15 עד 45 | מחברים את ה־API | `smoke_test` אומר OK |
| 45 עד 55 | מקליטים יום רגיל | יש קובץ ב־`private/` |
| 55 עד 65 | סבב ראשון, עם Haiku | יש ציון אמיתי ראשון |
| 65 עד 75 | מודדים את Haiku | PASS או FAIL לכל שורה |
| 75 עד 85 | הצינור בוחר הגדרות, סבב שני עם Haiku | ציון שני, להשוואה |
| 85 עד 120 | לולאת שיפור: שינוי אחד, סבב אחד | טבלה עם שורה לכל שינוי |

אם אתם מאחרים: מדלגים על המדידה ועל Haiku, לא על ההקלטה.

### 1. עובדות (0 עד 15)

שואלים את המארגנים, לפי הסדר:

1. **האם מותר ש־Haiku יאשר פעולה מראש, "אם יופיע עוד סימן"?** אצלנו כל פעולה היא החלטה של Haiku, וזה חוסך את ההמתנה שלו. ההסבר ב־[DAY-OF.md](DAY-OF.md).
2. איך מחושב הציון, ומה המחיר של פגיעה במישהו תמים?
3. האם אפשר לראות את הרשת בלי תוקף, ולו לכמה דקות?
4. מה התוקף זוכר בין סבבים, והאם אפשר לאפס אותו?
5. כמה סבבים, כמה זמן כל אחד, והאם השמות והכתובות מתחלפים ביניהם?

את התיעוד שלהם שומרים ב־`private/`, ש־git לא מעלה. ואז מדביקים ל־Claude Code:

</div>

```
Read private/ (the organisers' documents), agents/yossi/claude-code/challenges/default/challenge.json and
agents/yossi/claude-code/challenge.py.
Create agents/yossi/claude-code/challenges/real/challenge.json with the facts of this challenge. Keep every key.
- scoring: positive numbers, a penalty is written without a minus. Spread their stages over our five:
  before entry, first entry, more rights, moving between machines, reaching the goal.
- actions: map theirs to our four names. Set "allowed": false for one they don't have. In "what_it_does",
  write what their documents say it does and what it breaks, starting with a verb ("cuts one machine off ..."). If they have an action we lack, tell me, don't add it.
- log_kinds: only the kinds their logs really have. delay_ticks: how long an action takes to land.
- network.office_networks: their internal address ranges. never_touch: machines that must stay up,
  such as the log server.
- who_may_act: "haiku_only". Every action is Haiku's decision (see DAY-OF.md).
- clock.tick_seconds: one step of their clock, or 1 if it is continuous.
The repository is public: put no key, address of their system or copied text in this file. Use short words of your own.
Then run: python3 agents/yossi/claude-code/pipeline.py check --challenge real
Finish with two short lists: what you took from the documents, and what you had to guess.
```

<div dir="rtl">

קוראים את רשימת הניחושים. ניחוש על קנסות או על פעולות שווה שאלה למארגנים.

### 2. חיבור (15 עד 45)

הפרומפט המלא ב־[CONNECT.md](../../../shared/connect/CONNECT.md). שלוש תוספות לסוכן הזה, להדביק אחריו:

</div>

```
Three additions for the agent in agents/yossi/claude-code:
- An internal machine as the source of a login or connection must become "host:<its name>", even if their logs
  give its internal address. If there is a list of machines and addresses, use it for the translation. If there
  is none, leave the address as it is and tell me how many events are affected: the agent can't see spreading there.
- Every field in FIELDS in agents/yossi/claude-code/case_file.py must be filled, or the event is skipped.
  If a field does not exist in their logs, use a fixed word such as "unknown" and tell me which.
- If their query returns a limited number of rows, keep asking until there are no more, in every fetch.
Save the adapter as private/arena_adapter.py. From the root of the repo it is then
private.arena_adapter:ArenaAdapter.
```

<div dir="rtl">

בכל טרמינל שמריץ פקודה מול הזירה, מגדירים קודם את הכתובת והמפתח שלהם. רק שם, אף פעם לא בקובץ:

</div>

```
export ARENA_URL=<their address> ARENA_TOKEN=<our token>
python3 -m shared.connect.smoke_test --adapter private.arena_adapter:ArenaAdapter
```

<div dir="rtl">

את הפקודות הארוכות (`record`, `live`, `tune`) מריצים בטרמינל משלכם. Claude Code עוצר פקודה אחרי שתי דקות, אלא אם מבקשים ממנו להריץ אותה ברקע.

### 3. הקלטה של יום רגיל (45 עד 55)

**זה השלב החשוב ביותר, וקל לדלג עליו.** "הריצו כאן tar.exe" לא אומר כלום. "הריצו כאן tar.exe ואף אחד אף פעם לא הריץ אותו" הוא סימן. בלי הקלטה הסוכן לא יודע להבדיל.

</div>

```
python3 agents/yossi/claude-code/pipeline.py record --adapter private.arena_adapter:ArenaAdapter --seconds 300
```

<div dir="rtl">

- **יש סביבה בלי תוקף:** מקליטים 5 דקות או יותר, ועדיף פעמיים. אפשר לתת ל־`live` כמה קבצים.
- **אין סביבה כזו:** מקליטים סבב שלם בלי להגן, ומבקשים מ־Claude Code לחתוך את הקובץ לפני הסימן הראשון של התוקף. גם שתי דקות נקיות עדיפות על כלום.
- **השמות מתחלפים בין סבבים:** ההקלטה תעזור פחות, והיא אפילו תזיק אם כל מחשב ייראה חדש. בודקים את זה בסבב אחד עם הקלטה ואחד בלי.

### 4. סבב ראשון (55 עד 65)

</div>

```
python3 agents/yossi/claude-code/pipeline.py live --challenge real --brain haiku \
    --adapter private.arena_adapter:ArenaAdapter --recording private/ordinary.jsonl
```

<div dir="rtl">

רושמים את הציון. מעכשיו כל שינוי נמדד מולו. Haiku מחליט כאן על כל פעולה, אז צריך `ANTHROPIC_API_KEY` בטרמינל.

### 5. למדוד את Haiku (65 עד 75)

</div>

```
python3 agents/yossi/claude-code/pipeline.py measure --challenge real --save
```

<div dir="rtl">

20 קריאות, בערך סנט אחד. כל שורה היא PASS או FAIL עם מה לעשות. `--save` כותב את המהירות והטעויות שנמדדו לקובץ האתגר. **מה שחשוב כאן הוא המהירות:** אצלנו המבחן יוצא FAIL גם כש־Haiku עוזר, כי הוא כולל פעולות שלא נותנים לו.

ואז, על איזו פעולה כדאי לשאול אותו? זה רץ על הסימולציות שלנו, אז אפשר דרך חשבון Claude ובלי לגעת בתקציב. בערך דקה וחצי:

</div>

```
python3 agents/yossi/claude-code/pipeline.py games --challenge real --via claude-code --ask all --save
```

<div dir="rtl">

הסדר חשוב: `measure --save`, אחריו `games --save`, ורק אז `tune`. כל שמירה מחליפה את הטעויות של הקודמת.

**למה "פעל נגד תמים" חשוב יותר מ"פספס תקיפה"?** כי כמעט כל המקרים הלא ברורים הם של אנשים תמימים. מודל שטועה ב־10% מהם פוגע שוב ושוב, גם ביום שבו אין שום תוקף. תקיפה שפוספסה, לעומת זאת, חוזרת לשולחן עם הסימן הבא.

### 6. לבחור הגדרות (75 עד 85)

</div>

```
python3 agents/yossi/claude-code/pipeline.py tune --challenge real
python3 agents/yossi/claude-code/pipeline.py live --challenge real --brain haiku \
    --adapter private.arena_adapter:ArenaAdapter --recording private/ordinary.jsonl
```

<div dir="rtl">

`tune` לוקח דקה עד שלוש, בחינם. הוא משחק אלפי משחקים בסימולציות שלנו **לפי הניקוד שלהם**, מדפיס מה כדאי לשנות קודם, וכמה Haiku שווה בכל מהירות. הוא לא מכיר את התוקף שלהם, אז הבחירה שלו היא נקודת התחלה. סבב אמיתי מנצח אותו תמיד.

### 7. לולאת השיפור (85 עד 120)

אחרי כל סבב, מדביקים:

</div>

```
Read the newest runs/live-*.jsonl (what we did and why) and runs/live-*.events.jsonl (everything we saw). Do not change code yet.
1. What did the attacker do, step by step, and at which tick could we first have known?
2. Which of our actions were wrong, and which sign caused each one?
3. For the first attacker step we missed: is the evidence in the logs at all? If yes, which sign in
   agents/yossi/claude-code/case_file.py should have caught it, and why did it not?
Then propose ONE change, the smallest that would have helped, and how we will know if it worked.
```

<div dir="rtl">

| מה רואים | מה משנים קודם |
|---|---|
| הוא לא עשה כלום, והתוקף ניצח | סימן חסר ב־`case_file.py`. בודקים קודם שה־adapter ממלא את השדות |
| הוא פעל, אבל מאוחר | `act_at` נמוך יותר לפעולה הזולה, או סימן שמופיע מוקדם יותר |
| הוא פוגע בתמימים, הרבה מהם מאותו סוג | ההקלטה קצרה מדי. מקליטים עוד |
| הוא פוגע בתמימים בגלל Haiku | `"ask_model_at": 99` לפעולה הזאת ב־`settings.json` |
| התוקף חזר אחרי שנחסם | פועלים על החשבון והמחשב, לא על הכתובת |
| "action not ok" ביומן | ה־adapter. בודקים את השם שנשלח |

**הכלל:** שינוי אחד, סבב אחד, שורה אחת בטבלה. אם שני שינויים ברצף לא עזרו, חוזרים ללוגים.

**מבחן מהמקרים שלהם.** `live --brain advice` שואל את Haiku על כל מקרה לא ברור ורק רושם מה הוא ענה. הקוד לבדו מגן, אז אין סיכון. כשיש כ־20 שאלות (הקבצים `runs/live-*.questions.json`), ממלאים בכל אחת `"right": "act"` או `"wait"` לפי מה שקרה באמת, ומודדים עליהן: `measure --cases runs/<הקובץ>`. זה המבחן הטוב ביותר ל־`prompt.md`, כי אלה המקרים שלהם ולא שלנו.

## עד סוף היום

- **לפני כל סבב הערכה:** בודקים שהבדיקות עוברות, שומרים גרסה עם `git tag`, ולא נוגעים יותר. שינוי של הרגע האחרון הוא ההימור הגרוע ביותר.
- **לא חושפים את הגרסה הטובה ביותר (הסקה).** אם התוקף זוכר סבבים, כל אימון מלמד אותו לנצח אתכם. מתאמנים עם גרסאות שונות, ואת הסופית מריצים מעט.
- **בין שני סבבי ההערכה:** משנים רק מה שהסבב הראשון הראה. אם הציון היה טוב, לא משנים.
- **תקציב:** כמעט כל הכסף הולך על התוקף. `check` מדפיס כמה סבבים נשארו בערך. משאירים לפחות 20% לסבבי ההערכה.
- **מתי לוותר על Haiku:** אם `games` מראה שהוא מוריד נקודות, או שסבבים אמיתיים מראים את זה. אבל אם הכללים דורשים שהוא יחליט, משנים את `who_may_act` ב־`challenge.json`, כמו שכתוב ב־[DAY-OF.md](DAY-OF.md).

## אם תגיעו לחמש הראשונות

המארגנים אמרו רק שחמש הקבוצות מציגות לשופטים. כל השאר כאן הוא **הסקה שלנו**, לפי מה שמקובל באירועים כאלה. שופטים כנראה ירצו לשמוע:

1. **החלטה אחת ברורה ולמה.** "Haiku מחליט על כל פעולה. הקוד לא מחליט, הוא מכין לו תיק קצר עם מה שחדש כאן לעומת יום רגיל, כדי שההחלטה תהיה מהירה."
2. **משהו שנכשל ומה למדתם.** יש לנו סיפור אמיתי: הסוכן קיבל 77 במבחן שלנו ו־4 במבחן שלא ראינו. ואז לימדנו אותו מה רגיל בארגון. הפירוט ב־[EXPERIMENTS.md](EXPERIMENTS.md).
3. **הדגמה של סבב אחד**, עם הרגע שבו הוא תפס את התוקף ולמה.
4. **מה המגבלות.** מי שאומר איפה הסוכן שלו ייכשל נשמע אמין יותר.

שאלה שכדאי להתכונן אליה: "למה בכלל צריך כאן LLM?" תשובה כנה: כדי להכריע במקרים שהקוד לא יכול, למשל אם שם של תוכנה ורצף של פעולות מתאימים לעובד או לפורץ. כמה זה תרם יראו המספרים שתמדדו באותו יום.

## חזרה גנרלית, היום

לפני שמתמודדים עם האמיתי, עושים את כל המסלול על מארגן מומצא, עם שעון של שעתיים. הקובץ [drill/BRIEF.md](drill/BRIEF.md) מחליף את התיעוד של המארגנים. אל תקראו את `drill/server.py` לפני כן.

</div>

```
python3 agents/yossi/claude-code/drill/server.py --ordinary    # terminal 1: an ordinary day, to record
python3 agents/yossi/claude-code/drill/server.py --seed 7      # terminal 1: a round with an attacker
```

<div dir="rtl">

כל הפעלה של השרת היא סבב חדש, והשעון רץ מרגע ההפעלה. לכן מכינים את הפקודה בטרמינל השני, מפעילים את השרת, ומיד אחריו את הסוכן.

**כבר ניסינו (22.12).** סוכן קוד שקיבל רק את המדריך ואת ה־BRIEF, ולא ידע מה יש בשרת, עבר את כל שבעת השלבים ב־12 דקות. צוות אנושי יצטרך יותר, בעיקר לקריאה ולשאלות. עם הקלטה: התוקף נעצר, בלי טעויות, אבל בשלב האחרון (10 נקודות מתוך 50). בלי הקלטה: נעצר, עם שתי טעויות, וציון של מינוס 40. החזרה מצאה תשעה מקומות שבהם המדריך או הפקודות בלבלו, והם תוקנו.

</div>
