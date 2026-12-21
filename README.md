# מגן אוטונומי להאקתון Agent Arena

כל מה שידוע על האירוע מרוכז ב־[HACKATHON.md](HACKATHON.md), ומצגת תדריך ליוסי ולרועי נמצאת ב־[briefing/briefing.pdf](briefing/briefing.pdf).
סביבת תרגול, שלד סוכן ו־eval משותפים נמצאים ב־[shared/](shared/README.md), וצ'קליסט ליום עצמו ב־[DAY-OF.md](DAY-OF.md).

מפתחים במקביל בשתי תיקיות, משווים ביצועים ובוחרים מגן אחד להרצה בזמן אמת. המאגר הראשי שומר את הגרסה המדויקת של כל צוות באמצעות Git submodules.

| מפתח | תיקיית עבודה | מאגר עצמאי |
| --- | --- | --- |
| יוסי | `agents/yossi` | [agent-arena-yossi](https://github.com/yosishe/agent-arena-yossi) |
| רועי | `agents/roi` | [agent-arena-roi](https://github.com/yosishe/agent-arena-roi) |

בתוך [הסוכנים של יוסי](https://github.com/yosishe/agent-arena-yossi) יש מאגרים נפרדים לפיתוח עם [Codex](https://github.com/yosishe/agent-arena-yossi-codex), [Antigravity](https://github.com/yosishe/agent-arena-yossi-antigravity) ו־[Claude Code](https://github.com/yosishe/agent-arena-yossi-claude-code).

## הורדת הפרויקט

מתקינים [Gitleaks](https://github.com/gitleaks/gitleaks) ומריצים את הפקודות הבאות כדי להוריד את כל המאגרים, להפעיל סריקה לפני כל קומיט ולבדוק את הגרסאות.

```sh
git clone --recurse-submodules https://github.com/yosishe/agent-arena-defender.git
cd agent-arena-defender
sh setup.sh
```

אם כבר הורדתם את המאגר הראשי בלי התיקיות, הריצו מתוכו `git submodule update --init --recursive` ואחר כך `sh setup.sh`.

## פיתוח והשוואה

1. פותחים ענף עבודה בתוך התיקייה האישית, למשל `git -C agents/roi switch -c first-variant`. בוחרים שם ענף חדש לכל ניסוי.
2. מתאימים את המגן לממשק הרשמי כשנקבל אותו. המגן צריך לפעול עצמאית בזמן אמת עם `claude-haiku-5-5`.
3. בודקים מקומית על נתוני דמה. בסביבת האימון משווים את הגרסאות בתנאים דומים ככל האפשר ורושמים את סדר ההרצות כי התוקף לומד.
4. מעתיקים את [טופס ההשוואה](comparison.md) לקובץ מקומי בתיקיית `runs/` ובוחרים יחד גרסה לכל סבב הערכה.

<a id="integration"></a>

## שילוב גרסה

שומרים את השינויים במאגר האישי ודוחפים אותם לגיטהאב תחילה. לאחר שהגרסה זמינה בענף הראשי של המאגר האישי, מעדכנים את ההפניה במאגר המשותף. הדוגמה מתייחסת ליוסי. רועי מחליף את `agents/yossi` ב־`agents/roi`.

```sh
git -C agents/yossi switch main
git -C agents/yossi pull --ff-only origin main
git add agents/yossi
git diff --cached --submodule
```

אחרי שבדקתם את ההבדלים, יוצרים קומיט במאגר המשותף ומעלים אותו לבדיקה. אחרי משיכת שינויים במאגר הראשי מריצים `git submodule update --init --recursive` כשהתיקיות נקיות.

## מה נשאר מקומי

כל המאגרים ציבוריים. שומרים מפתחות במשתני סביבה בלבד. משאירים חומרי אירוע שלא אושרו לפרסום תחת `private/` ותוצאות הרצה תחת `runs/`. אין להעלות לוגים, כתובות פנימיות או קישורי גישה.
