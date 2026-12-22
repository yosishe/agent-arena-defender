# מגן אוטונומי להאקתון Agent Arena

**[מפת המודולים](MODULES.md):** מה יש בכל תיקייה, איך מריצים, ומאיפה מתחילים.

יוסי ורועי מפתחים כאן גרסאות של מגן אוטונומי, משווים ביניהן ובוחרים מגן אחד לכל סבב הערכה. כל תיקיות העבודה נמצאות במאגר הזה.

כל מה שידוע על האירוע מרוכז ב־[HACKATHON.md](HACKATHON.md), מצגת תדריך ליוסי ולרועי נמצאת ב־[briefing/briefing.pdf](briefing/briefing.pdf), מצגת למידה על המושגים ועל מה שהמארגנים מצפים מאיתנו נמצאת ב־[briefing/learning-deck.pdf](briefing/learning-deck.pdf), ומיני קורס מעשי ב־[briefing/mini-course.md](briefing/mini-course.md). המחקרים לקראת האירוע נמצאים ב־[research/](research/agents/README.md). סביבת תרגול, שלד סוכן ו־eval משותפים נמצאים ב־[shared/](shared/README.md), וצ'קליסט ליום עצמו ב־[DAY-OF.md](DAY-OF.md).

**[תיקיית העבודה המשותפת ב־Google Drive](https://drive.google.com/drive/folders/1fk3nSVlOFr54Q_DOTyuVV20Gu9KfaQrQ?uuspdrive_link)** · פתוחה לציבור

| מפתח | תיקיית עבודה | גרסאות |
| --- | --- | --- |
| יוסי | [הסוכנים של יוסי](agents/yossi/) | [Codex](agents/yossi/codex/) · [Antigravity](agents/yossi/antigravity/) · [Claude Code](agents/yossi/claude-code/) |
| רועי | [הסוכנים של רועי](agents/roi/) | [תיקיית הפיתוח של רועי](agents/roi/) |

## התחלת עבודה

מתקינים [Gitleaks](https://github.com/gitleaks/gitleaks), מורידים את המאגר ומפעילים סריקת סודות לפני כל קומיט.

```sh
git clone https://github.com/yosishe/agent-arena-defender.git
cd agent-arena-defender
sh setup.sh
```

אם יש לכם עותק מהמבנה הישן עם מאגרים נפרדים, שמרו את השינויים המקומיים והורידו עותק חדש לתיקייה אחרת.

## פיתוח במקביל

יוצרים ענף נפרד לכל ניסוי. להפעלת כמה כלי פיתוח בו־זמנית אפשר לפתוח לכל כלי עותק עבודה נפרד של אותו מאגר. לדוגמה, משורש המאגר מריצים את הפקודות הבאות.

```sh
git worktree add -b yossi/codex ../arena-codex main
git worktree add -b yossi/antigravity ../arena-antigravity main
git worktree add -b yossi/claude-code ../arena-claude-code main
```

כל כלי עובד בתיקייה המתאימה לו בעותק שלו. רועי עובד תחת `agents/roi/` בענף משלו. לפני מיזוג בודקים את השינויים ואת תוצאות הבדיקה ומגישים בקשת משיכה למאגר הזה.

## בחירת מגן

1. מתאימים את המגן לממשק הרשמי כשנקבל אותו. המגן צריך לפעול עצמאית בזמן אמת עם `claude-haiku-5-5`.
2. בודקים מקומית על נתוני דמה. בסביבת האימון משווים גרסאות בתנאים דומים ככל האפשר ומתעדים את סדר ההרצות כי התוקף לומד.
3. מעתיקים את [טופס ההשוואה](comparison.md) לקובץ מקומי בתיקיית `runs/` ובוחרים יחד גרסה לכל אחד משני סבבי ההערכה.

המאגר והדרייב פתוחים לציבור. שומרים מפתחות במשתני סביבה בלבד. משאירים חומרי אירוע פרטיים תחת `private/` ותוצאות הרצה תחת `runs/`. אין להעלות לוגים, כתובות פנימיות או קישורי גישה פרטיים.
