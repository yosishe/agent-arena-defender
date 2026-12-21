# פיתוח המגן עם Claude Code · Agent Arena

[הסוכנים של יוסי](https://github.com/yosishe/agent-arena-yossi) · [המאגר המשותף של יוסי ורועי](https://github.com/yosishe/agent-arena-defender)

כאן יוסי מפתח בעזרת Claude Code גרסה של המגן האוטונומי להאקתון. כלי הפיתוח משתנה בין המאגרים. בכל הגרסאות המגן עצמו ירוץ בזמן התחרות על `claude-haiku-5-5`.

## התחלת עבודה

אם הורדתם את המאגר בנפרד, התקינו [Gitleaks](https://github.com/gitleaks/gitleaks) והפעילו את סריקת הסודות בעותק החדש.

```sh
git config --local core.hooksPath .githooks
git hook run pre-commit
```

אם הגעתם דרך המאגר המשותף, פתחו ענף עבודה מתוך התיקייה `agents/yossi/claude-code` לפני העריכה.

```sh
git switch -c first-variant
```

תעדו כיצד להריץ את הגרסה ולבדוק אותה על נתוני דמה. שמרו מפתחות במשתני סביבה והשאירו חומרי אירוע פרטיים מחוץ למאגר הציבורי.

אחרי פרסום גרסה בדוקה, עדכנו את ההפניה `claude-code` [במאגר הסוכנים של יוסי](https://github.com/yosishe/agent-arena-yossi#integration).
