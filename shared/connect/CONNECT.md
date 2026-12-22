<div dir="rtl">

# ערכת חיבור מהיר ל־API לא מוכר

ה־API של המארגנים ייחשף רק ביום עצמו, ושם סביר שילך הכי הרבה זמן. הערכה הזו הופכת את החיבור לתהליך קבוע: נותנים ל־Claude Code את התיעוד, הוא כותב `OrganizersAdapter`, ו־`smoke_test` בודק שהוא עומד בחוזה שהסוכן צריך. בלי לגעת ב־`agent.py` או ב־`rules.py`.

## החוזה

הסוכן מדבר עם העולם רק דרך ארבע פונקציות. כל adapter חייב לקיים אותן:

| פונקציה | מה היא מחזירה |
|---|---|
| `fetch_logs(since)` | אירועים חדשים, **כל אירוע פעם אחת בלבד**, בפורמט שלנו, עם המזהה שלהם בשדה `id`. `since` הוא רמז בלבד |
| `do_action(action, target)` | מבצעת פעולה ומחזירה `dict` עם `ok`. היעד הוא שם רגיל, למשל `ws-01` או כתובת |
| `list_actions()` | שמות הפעולות, בשמות שלנו: `block_ip`, `isolate_host`, `disable_account`, `kill_process` |
| `now()` | הזמן הנוכחי ב־ticks, מספר שלם שלא יורד |
| `status()` (רשות) | `{"state": "running"}` עד שהסבב נגמר |

הפורמט שלנו לאירועים מופיע ב־`smoke_test.py` (`KINDS`). ה־adapter מתרגם את השמות שלהם לשמות שלנו. ככה הגלאים והסוכן עובדים בלי שינוי.

## תרגול על API מומצא

1. מפעילים את השרת המומצא בטרמינל אחד:

```
python3 -m shared.connect.practice.server --attacker slow --busy --tick-seconds 0.3
```

השרת עוצר לבד כמה שניות אחרי שהסבב נגמר (בערך חצי דקה). לכל ריצה חדשה מפעילים אותו שוב.

2. פותחים את Claude Code בשורש ה־repo, ומדביקים את הפרומפט מהסעיף הבא, עם `shared/connect/practice/API.md` בתור התיעוד.
3. בודקים בטרמינל שני:

```
export ARENA_URL=http://127.0.0.1:8765 ARENA_TOKEN=practice-token
python3 -m shared.connect.smoke_test --adapter shared.connect.practice.my_adapter:RangeAdapter
python3 -m shared.connect.run_live --adapter shared.connect.practice.my_adapter:RangeAdapter
```

את פתרון הדוגמה שלנו אפשר לראות ב־`practice/solution_adapter.py`. כדאי לפתוח אותו רק אחרי שניסיתם.

## הפרומפט ל־Claude Code

</div>

```
Read these first: <DOCS> (the arena API docs), <STARTER> (the organizers' starter agent, if any),
shared/defender/adapter.py, shared/connect/smoke_test.py and shared/connect/CONNECT.md.

Write a class <CLASS> in <FILE>, constructed as <CLASS>(url, token), that implements the adapter
contract our agent uses: fetch_logs(since), do_action(action, target), list_actions(), now(),
and status() if the API reports when a round is over.

Rules:
- fetch_logs must return each event exactly once, in order, as dicts in our format (KINDS in
  smoke_test.py): "tick" (int) and "kind" plus that kind's fields, and "id" set to the API's own
  record id. Use the API's own cursor or ids to avoid repeats, not timestamps alone.
- Translate their names to ours. Map their event types to our kinds, their address and host
  fields to src_ip / dst_host / host, and an internal host as a source to "host:<name>".
- now() returns whole ticks, never decreasing. If the API gives clock times, derive ticks from
  the start time and the tick length, and say in a comment what you assumed.
- list_actions() returns our action names. Map them to theirs in do_action. If they offer an
  action we lack, list it in a comment at the top instead of inventing support for it.
- Use only the Python standard library (urllib) unless the starter agent already uses something.
- Never print or log the token. Never write keys, logs or their docs into files tracked by git;
  anything private goes under private/, which git ignores.
- Do not change shared/defender/agent.py or shared/defender/rules.py.

Then run:
  python3 -m shared.connect.smoke_test --adapter <MODULE>:<CLASS>
and fix the adapter until it prints OK. Do not use --try-action unless I say we are in practice.
Finally show me a five-line summary of the mapping you chose and anything you had to guess.
```

<div dir="rtl">

## ניסינו את זה בעצמנו

נתנו את הפרומפט הזה כמו שהוא לסוכן קוד, עם `API.md` כתיעוד. הוא כתב adapter שעבר את `smoke_test` ואת ריצת `run_live`, תוך בערך שתי דקות. התיקונים שעשינו אחרי הניסיון: השדה `id` בחוזה (בלעדיו שני אירועים זהים באמת נראו ככפילות), פירוט על הזמנים ועל הסמן ב־`API.md`, והוראה להפעיל את השרת מחדש לכל ריצה.

## ביום עצמו

- את התיעוד ואת קוד המארגנים שומרים תחת `private/`, ש־git מתעלם ממנו. ה־repo ציבורי.
- `smoke_test` לא שולח פעולות. `--try-action` רק בסביבת האימון, אף פעם לא בסבב עם ניקוד.
- אם יש להם פעולות שאין לנו, מוסיפים אותן ל־`TAKE_ACTION_TOOL` ב־`agent.py` ול־prompt, בשינוי נפרד.
- השערה שלנו: הסוכן ההתחלתי שלהם אולי נותן ל־Haiku כלים לשאול את הלוגים בעצמו. אם כן, אפשר להשתמש בכלים שלהם בתוך ה־adapter, והגישה שלנו (הקוד מסכם, המודל מחליט) נשארת.

</div>
