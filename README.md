# הסוכנים של יוסי · Agent Arena

**[תיקיית העבודה המשותפת להאקתון ב־Google Drive](https://drive.google.com/drive/folders/1fk3nSVlOFr54Q_DOTyuVV20Gu9KfaQrQ?uuspdrive_link)** · פתוחה לציבור

שלושה מאגרי פיתוח נפרדים למגן האוטונומי של יוסי. בוחרים כלי פיתוח ופותחים את התיקייה המתאימה. [במאגר המשותף של יוסי ורועי](https://github.com/yosishe/agent-arena-defender) משווים בין הגרסאות ובוחרים מגן להרצה.

| כלי פיתוח | תיקייה | מאגר בגיטהאב |
| --- | --- | --- |
| Codex | `codex/` | [agent-arena-yossi-codex](https://github.com/yosishe/agent-arena-yossi-codex) |
| Antigravity | `antigravity/` | [agent-arena-yossi-antigravity](https://github.com/yosishe/agent-arena-yossi-antigravity) |
| Claude Code | `claude-code/` | [agent-arena-yossi-claude-code](https://github.com/yosishe/agent-arena-yossi-claude-code) |

## הורדת כל הסוכנים של יוסי

מתקינים [Gitleaks](https://github.com/gitleaks/gitleaks) ומריצים את הפקודות להורדת שלוש התיקיות ולהפעלת סריקת סודות לפני כל קומיט.

```sh
git clone --recurse-submodules https://github.com/yosishe/agent-arena-yossi.git
cd agent-arena-yossi
sh setup.sh
```

אם כבר הורדתם את המאגר המשותף, התיקיות נמצאות תחת `agents/yossi/`. לעדכון עותק קיים עם תיקיות עבודה נקיות, הריצו משורש המאגר המשותף את הפקודות הבאות.

```sh
git pull --ff-only
git submodule update --init --recursive
sh setup.sh
```

## פיתוח

פותחים ענף חדש בתוך התיקייה של הכלי הנבחר, למשל `git -C codex switch -c first-variant`. שומרים את הקוד והבדיקות באותה תיקייה. בכל הגרסאות המגן ירוץ בזמן התחרות על `claude-haiku-5-5`.

כל המאגרים ציבוריים. משתמשים בנתוני דמה לבדיקות, שומרים מפתחות במשתני סביבה ומשאירים חומרי אירוע פרטיים מחוץ לגיטהאב.

<a id="integration"></a>

## שילוב גרסה בצוות

1. בודקים את הגרסה ודוחפים אותה למאגר של כלי הפיתוח.
2. מתוך מאגר הסוכנים של יוסי מעדכנים רק את ההפניה המתאימה, למשל `git add codex`. בודקים באמצעות `git diff --cached --submodule`, יוצרים קומיט ודוחפים אותו.
3. מעדכנים את ההפניה `agents/yossi` [במאגר המשותף](https://github.com/yosishe/agent-arena-defender#integration).
