# Cookie Porter — Zero-Knowledge Sync Server

שרת סנכרון אופציונלי לכספת המוצפנת של Cookie Porter.
השרת **לעולם לא מקבל** את סיסמת ההצפנה המקומית ואינו מסוגל לפענח את הקוקיז.

## אבטחה מובנית
- אימות משתמשים עם **Argon2id** (`m=65536`, `t=3`, `p=1`) + מלח אקראי.
- **2FA (TOTP RFC 6238)** מובנה + הגנה מפני שימוש חוזר באותו קוד.
- **Rate Limiting + נעילה מדורגת** נגד ניחוש סיסמאות.
- **Session Tokens בזיכרון בלבד** (TTL של 10 דקות) וביטול מיידי ב־`/api/logout`.
- **דחיית קבצים לא מוצפנים** או מעטפות עם מטא-דאטה גלוי.
- **Versioning + Optimistic Locking (`expectedVersion` / `ETag`)**: שומר 5 גרסאות מוצפנות אחרונות ומונע דריסה מקבילה (`409 Conflict`).
- כותרות `Cache-Control: no-store` ו-CORS מוגבל.

## הרצה מהירה
```bash
npm install
cp .env.example .env
npm start
```

מומלץ להריץ מאחורי Reverse Proxy עם HTTPS (כמו Caddy, Nginx או Cloudflare Tunnel).
