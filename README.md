# Video SNS Ad Manager

A web app for planning and tracking social-media video ad content: channels and accounts, videos, performance, recommendations, and team access with admin approval.

**Stack:** HTML, CSS and vanilla JavaScript (single file, no build step) · Chart rendering built in · Supabase (Postgres + Auth) for the optional shared backend · i18next with 11 languages

## Run it now — no database needed

```bash
python -m http.server 8080     # then open http://localhost:8080
```

With no `config.js`, the app runs in **local mode**. Sign in with `admin` or `staff` (password `admin1234`); data is saved in your browser's storage and nothing is sent anywhere. Use Settings to export and import a backup.

## Features

- Channel and account management across social platforms.
- Video library with status, schedule, tags and per-video performance (views, engagement, bookings).
- KPI dashboard and charts; recommendation list generated from performance.
- Team access: username or email sign-up, admin approval, roles (admin, member).
- Settings: branding (name, logo), theme and layout, login themes, dashboard backgrounds, language, data backup, change log.
- 11 languages: Arabic, Greek, English, Hindi, Italian, Korean, Punjabi, Tagalog, Vietnamese, Cantonese, Chinese.

## Connect Supabase (optional, for shared accounts and data)

1. Create a Supabase project and run `supabase/migrations/0001_schema.sql` in the SQL editor.
2. Create `config.js` next to `index.html`:
   ```js
   window.VIDEO_CONFIG = { supabaseUrl: 'https://YOUR-PROJECT.supabase.co', supabaseAnonKey: 'YOUR-ANON-KEY' };
   ```
3. Sign up in the app, then make yourself the first admin in the SQL editor: `select public.set_member('you@example.com', true);`

## Layout

```
index.html           the app
i18n/                language packs (English is inline)
assets/, vendor/     logo and vendored libraries
supabase/migrations/ database schema
login-themes/, dash-backgrounds/   scenes and backgrounds
```
