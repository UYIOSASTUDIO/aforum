# Admin-System: Sicherheits- und Architektur-Spezifikation

Status: Implementation-ready
Audience: Implementing developer
Scope: Umbau des bestehenden Admin/Audit-Systems zu einem mehrstufig abgesicherten Modell

## 1. Zielsetzung und Bedrohungsmodell

Das Forum läuft als Tor Hidden Service. Der Admin-Account ist ein hochwertiges Ziel: wer ihn übernimmt, kann Inhalte löschen, User bannen, sich selbst zur Plattformautorität ernennen und das Audit-Log gegen sich selbst manipulieren. Diese Spezifikation beschreibt den Umbau auf ein Modell, das Admin-Übernahme erschwert, destruktive Aktionen abriegelt und forensische Integrität intakt hält — ohne den Tagesbetrieb für legitime Mods unbequem zu machen.

Drei Architekturprinzipien:

1. **Trennung von Plattform-Operationen und Inhaltsmoderation.** Was fundamental ist (Admin-Bootstrap, Rollenänderung, Audit-Integritätsprüfung, TOTP-Reset) lebt in einem CLI-Tool und braucht Server-Shell-Zugriff. Was alltäglich ist (Thread löschen, User bannen, Restore) bleibt im Web hinter Step-up-Auth.
2. **Mehrstufige Authentifizierung für Admin.** Passwort allein reicht nicht; TOTP ist Pflicht für Admins.
3. **Defense in depth bei destruktiven Aktionen.** Selbst ein Angreifer mit aktiver Admin-Session muss bei jeder zerstörerischen Aktion erneut authentifizieren.

Akzeptierte Annahmen: SQLite-Datei und At-Rest-Key liegen auf demselben Server; ein Angreifer mit Server-Shell-Zugriff hat ohnehin Vollzugriff. Diese Spec verteidigt nicht gegen Server-Compromise, sondern gegen Account- und Session-Übernahme über das Web.

## 2. Komponenten

### 2.1 CLI-Admin-Binary (`forum-admin`)

Zweites Cargo-Binary unter `src/bin/admin.rs`. Wiederverwendung der bestehenden DB-Verbindungslogik (`AppState` ohne den Axum-Router-Teil). Kein HTTP-Server. Aufruf nur lokal auf dem Server, typischerweise via SSH.

Subcommands:

```
forum-admin user list
forum-admin user promote <username>
forum-admin user demote <username>
forum-admin user reset-password <username>      # generiert Passwort, gibt es einmal aus
forum-admin user totp-reset <username>          # invalidiert TOTP, User muss neu enrollen
forum-admin user force-logout <username>
forum-admin user unban <username>

forum-admin audit dump [--actor=…] [--since=…] [--action=…]
forum-admin audit verify                        # prüft Hash-Kette (siehe 2.7)

forum-admin maintenance enable
forum-admin maintenance disable

forum-admin db vacuum
forum-admin db stats
```

Jeder Aufruf schreibt selbst einen Audit-Eintrag mit `actor = "cli:" + std::env::var("USER")`. Output ist klartext, parsefreundlich (TSV bei `audit dump`).

### 2.2 Admin-Bootstrap (kein "erster User wird Admin" mehr)

Den bestehenden Pfad in `register()`, der bei `users.count() == 0` Rolle `admin` vergibt, **ersatzlos löschen**. Stattdessen:

- Beim Server-Start liest `main()` `FORUM_ADMIN_USERNAME` aus der Umgebung.
- Existiert der User: `UPDATE users SET role='admin' WHERE username=?` (idempotent, schreibt Audit-Eintrag mit `actor='system:bootstrap'`, sofern Rolle sich tatsächlich geändert hat).
- Existiert er nicht: Server läuft normal, loggt `WARN: bootstrap admin user "<name>" does not yet exist`. Operator registriert den User über die Web-Registrierung; nächster Server-Restart oder manueller `forum-admin user promote <name>` setzt die Rolle.
- Backup-Pfad: `forum-admin user promote <username>` aus dem Terminal funktioniert immer und ist die einzig autorisierte Möglichkeit, einen Admin zu schaffen, falls die ENV nicht gesetzt ist.
- Web-Registrierung setzt **immer** `role='member'`.
- Es existiert **kein** Web-Endpoint, der Rollen ändert.

### 2.3 TOTP für Admin-Login (Pflicht)

Crate: `totp-rs` (gut auditiert, keine Netzwerk-Abhängigkeiten).

Schema-Migration:

```sql
ALTER TABLE users ADD COLUMN totp_secret_enc BLOB;     -- AES-256-GCM verschlüsselt mit dem bestehenden At-Rest-Key
ALTER TABLE users ADD COLUMN totp_enrolled_at TEXT;    -- NULL = nicht enrolled
```

Erstanmeldung-Flow für Admins:

1. Admin loggt sich mit Username + Passwort + CAPTCHA ein. Server validiert, sieht `role='admin' AND totp_enrolled_at IS NULL` → keine reguläre Session, sondern ein kurzlebiger (10 Min, signiert, single-use) `pending_enroll` Cookie + Redirect auf `/account/totp/enroll`.
2. `/account/totp/enroll` (GET): generiert ein 160-bit Secret (sicheren RNG), zeigt es als alphanumerischen String + ASCII-QR-Code (Crate: `qrcode` mit Terminal-Renderer, kein PNG, keine externen Resources). Secret wird **noch nicht** in DB persistiert — es lebt im signierten Server-State (z.B. signiertes Cookie mit kurzer Lebensdauer).
3. `/account/totp/enroll` (POST mit 6-stelligem Code): Server verifiziert Code gegen das Secret aus dem Cookie. Bei Erfolg: Secret AES-GCM-verschlüsselt in `users.totp_secret_enc`, `totp_enrolled_at = now()`, Audit-Eintrag, reguläre Session ausstellen. Bei Fehler: Re-render der Enroll-Page.
4. Ab da ist TOTP für jeden Admin-Login zwingend.

Login-Flow danach:

- `POST /login` mit Username + Passwort + CAPTCHA → Server prüft Passwort. Bei Erfolg, falls `totp_enrolled_at IS NOT NULL`: **kein Session-Cookie**, stattdessen ein signiertes (HMAC-SHA256 mit Server-Secret) `pending_login`-Cookie mit 90s TTL, das `user_id` und `password_verified_at` enthält. Redirect auf `/login/totp`.
- `POST /login/totp` mit dem Cookie + 6-stelligem Code → Server entschlüsselt Secret, verifiziert TOTP mit ±1 Step Toleranz (RFC 6238), verbraucht das Cookie (single-use durch Nonce-Tracking oder durch kurze TTL), stellt reguläre Session aus.
- Wer einen Schritt überspringt oder den Cookie nach Ablauf vorzeigt, wird auf `/login` zurückgeworfen.

Reguläre Member dürfen TOTP optional aktivieren — derselbe Code-Pfad. Standard: aus.

### 2.4 Step-up-Auth für destruktive Aktionen

Zwei Klassen von Admin-Endpunkten:

- **Lesend / niedriges Risiko**: `/admin/audit`, `/admin/users` (Liste). Reguläre Admin-Session (siehe 2.5) reicht.
- **Destruktiv**: thread/post löschen, user bannen / muten / unbanen, restore thread, force-logout. Erfordert Step-up.

Step-up-Pattern:

1. GET-Endpunkt zur destruktiven Aktion liefert eine Confirm-Page mit:
   - Beschreibung der Aktion (was, gegen wen / welches Objekt, mit welchem Effekt).
   - Eingabefeld Passwort.
   - Eingabefeld TOTP-Code.
   - Hidden CSRF-Token mit 2-Min-TTL, an `(user.id, action_kind, target_id)` gebunden.
2. POST validiert Passwort, TOTP, CSRF, Session-Ownership. Erst dann wird der eigentliche Action-Handler aufgerufen.
3. Audit-Eintrag wird mit zusätzlichem Feld `step_up=1` markiert.

Implementierung als Helper:

```rust
async fn require_step_up(
    state: &AppState,
    user: &User,
    submitted_password: &str,
    submitted_totp: &str,
    csrf_token: &str,
    expected_action: ActionKind,
    target_id: Option<i64>,
) -> AppResult<()>;
```

Aufgerufen am Anfang jedes destruktiven Handlers, bevor irgendwas gemacht wird.

### 2.5 Admin-Session-Policy

Reguläre User-Sessions: 30 Tage TTL, kein Idle-Timeout (unverändert).

Admin-Sessions: 2h hard cap, 30min Idle-Timeout.

Schema-Erweiterung:

```sql
ALTER TABLE sessions ADD COLUMN last_seen_at TEXT;
ALTER TABLE sessions ADD COLUMN session_role TEXT;     -- 'member' | 'admin'
```

Verhalten:

- Beim Issue der Session wird `session_role` vom aktuellen `users.role` gesetzt; `expires_at = now + (admin ? 2h : 30d)`.
- Auf jedem authentifizierten Request: `last_seen_at = now()`. Wenn `session_role='admin' AND last_seen_at < now - 30min`: Session löschen, redirect zu Login.
- Bei `user.role`-Änderung (CLI promote/demote): **alle bestehenden Sessions des Users werden gelöscht**.
- Konfigurierbar über `FORUM_ADMIN_SESSION_HOURS` (Default 2) und `FORUM_ADMIN_IDLE_MINUTES` (Default 30).

### 2.6 Aggressive Lockout-Policy für Admin-Logins

Bestehender `login_attempts`-Mechanismus bekommt einen Sonderpfad. Bei Login-Versuchen für Usernames mit Rolle `admin`:

- 3 Fehlversuche in 15 Min → 1h Lockout.
- 6 Fehlversuche in 1h → 24h Lockout.
- Jeder Lockout schreibt Audit-Eintrag mit `action='admin_lockout'`.
- Member-Lockout-Werte bleiben unverändert.

Wichtig: Der Lockout wird basierend auf der **DB-Rolle** bei Login-Versuch entschieden, nicht erst nach erfolgreichem Passwort-Check. Sonst lernt ein Angreifer durch Timing, ob ein Username Admin ist.

### 2.7 Audit-Log: Hash-Kette für Tamper-Detection

Aktuelles Audit-Log ist append-only via Code, aber wer Schreibzugriff auf die SQLite-Datei hat, kann Zeilen löschen oder modifizieren. Lösung: Hash-Kette, in der jede Zeile den Hash ihres Vorgängers einbezieht.

Schema-Erweiterung:

```sql
ALTER TABLE audit_log ADD COLUMN prev_hash TEXT;       -- hex sha256, leer string für die erste Zeile
ALTER TABLE audit_log ADD COLUMN row_hash TEXT;        -- hex sha256
```

Insert-Logik (in einer Transaktion):

```
prev_hash = SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1   (oder "" wenn leer)
row_hash  = sha256_hex(prev_hash || actor || action || target_type || target_id || created_at)
INSERT INTO audit_log (..., prev_hash, row_hash) VALUES (..., prev_hash, row_hash)
```

`forum-admin audit verify` läuft die Tabelle nach `id ASC` durch, rechnet jede Row neu und vergleicht mit dem gespeicherten `row_hash`. Bei der ersten Abweichung wird die `id` ausgegeben — der Operator weiß, ab welcher Zeile manipuliert wurde.

Externe Anker-Datei (optional, aber empfohlen): Alle 24h schreibt der Server (Tokio-Task) den aktuellen letzten `row_hash` zusammen mit dem Timestamp in `FORUM_AUDIT_ANCHOR_PATH`. Diese Datei wird einmalig manuell mit `chattr +a` als append-only markiert. Damit kann ein Angreifer die SQLite-Tabelle zwar im Laufe der Zeit überschreiben, aber die Kette zu den extern verankerten Hashes wird brechen — die Manipulation ist erkennbar.

### 2.8 Moderationsfunktionen

Schema:

```sql
CREATE TABLE user_bans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  banned_by INTEGER NOT NULL REFERENCES users(id),
  reason TEXT NOT NULL,
  expires_at TEXT,                  -- NULL = permanent
  is_mute INTEGER NOT NULL DEFAULT 0,  -- 1 = mute (kein post), 0 = full ban (kein login)
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX idx_user_bans_active ON user_bans(user_id, expires_at);
```

Verhalten:

- **Full Ban** (`is_mute=0`): Login-Handler prüft, ob für den User ein nicht-abgelaufener Ban mit `is_mute=0` existiert → reject mit Hinweis. Beim Anlegen eines Bans werden alle bestehenden Sessions des Users gelöscht.
- **Mute** (`is_mute=1`): alle Posting-Handler (`create_thread`, `create_reply`, `create_category_message`) prüfen aktiven Mute → reject mit 403 + Banner. Lesen weiter erlaubt.
- **Unban**: Bans werden nicht gelöscht, sondern via CLI (`forum-admin user unban`) auf `expires_at = datetime('now')` gesetzt — die Historie bleibt forensisch erhalten.
- **Dauer-Parsing** beim Ban-Form: `7d`, `30d`, `12h`, `perm` (für permanent). Validierung server-seitig.

Endpoints (alle hinter Step-up):

```
GET  /admin/users                          # paginierte Liste
GET  /admin/users/{id}                     # Detail + Ban-Historie + offene Sessions
POST /admin/users/{id}/ban                 # form: reason, duration, type=ban|mute
POST /admin/users/{id}/sessions/revoke     # force-logout
POST /admin/threads/{id}/restore           # is_deleted=1 → 0
```

`unban` und `totp-reset` bewusst CLI-only (siehe 2.10).

### 2.9 Read-only-Modus

Mini-Tabelle `forum_state` als Key/Value-Store:

```sql
CREATE TABLE forum_state (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
```

Bekannte Keys: `maintenance_mode = "on" | "off"` sowie optional
`maintenance_reason`, `maintenance_duration`, `maintenance_eta`.

Toggle ausschließlich via CLI (`forum-admin system maintenance enable|disable`).
Bei `on` erhalten anonyme Nutzer und normale Member die Maintenance-Seite
mit HTTP 503. Registrierung und Member-Login sind gesperrt. Admin-Login
inklusive TOTP/Enrollment bleibt erreichbar; gültige Admin-Sessions dürfen
Boards, Threads und Moderationsfunktionen weiterhin nutzen. Beim Aktivieren
werden alle bestehenden Sessions gelöscht, damit offene Member-Formulare,
laufende Browser-Sessions und alte Admin-Sessions nicht über die
Maintenance-Grenze weiterverwendet werden.

### 2.10 Was ausdrücklich NICHT im Web-UI ist

- Rollenwechsel admin↔member: nur CLI.
- TOTP-Reset eines Users: nur CLI.
- Audit-Verifizierung: nur CLI.
- Initial-Admin-Promotion: nur CLI / ENV.
- Maintenance-Mode-Toggle: nur CLI.
- Permanenter Unban (Löschung der Ban-Historie): nicht erlaubt; nur Ablaufen-Lassen.

Diese Trennung ist absichtlich. Wenn der Web-Admin kompromittiert wird, kann der Angreifer keine weiteren Admins schaffen, kein TOTP zurücksetzen und das Audit-Log nicht unbemerkt manipulieren — das alles erfordert zusätzlich Server-Shell-Zugriff.

## 3. Konfiguration / Umgebungsvariablen

```
FORUM_ADMIN_USERNAME=…              # Bootstrap-Admin (siehe 2.2)
FORUM_ADMIN_SESSION_HOURS=2         # default 2
FORUM_ADMIN_IDLE_MINUTES=30         # default 30
FORUM_TOTP_ISSUER="Hello World"     # Anzeigename in Authenticator-Apps
FORUM_AUDIT_ANCHOR_PATH=/var/lib/forum/audit.anchor   # optional; aktiviert externe Anker
```

Bestehende ENVs (`DATABASE_URL`, `FORUM_BIND`, At-Rest-Key etc.) bleiben unverändert.

## 4. Implementierungsreihenfolge

Phase 1 — Bootstrap-Sicherheit (kein User-Impact, kann sofort gemerged werden)

1. Cargo-Workspace umstrukturieren oder zweites Binary in `[[bin]]` (`src/bin/admin.rs`).
2. CLI-Subcommands `user list`, `user promote`, `user demote`, `db stats`, `db vacuum`.
3. "Erster User = Admin"-Pfad in `register()` ersatzlos entfernen.
4. ENV-Bootstrap-Logik in `main()`.
5. Audit-Eintrag-Schreibung um `actor='cli:…'` erweitern.

Phase 2 — Auth-Härtung

6. Migration `totp_secret_enc` + `totp_enrolled_at`.
7. Enroll-Flow (`/account/totp/enroll`).
8. Login-mit-TOTP-Flow (`pending_login`-Cookie + `/login/totp`).
9. Migration `last_seen_at` + `session_role`. Idle-Timeout-Check + 2h-Hard-Cap.
10. Aggressive Admin-Lockouts in `login_attempts`.

Phase 3 — Step-up und Mod-Features

11. `require_step_up()` Helper + Confirm-Page-Pattern.
12. Bestehende destruktive Endpunkte (`/threads/{id}/delete`, OP-Pin etc.) auf Step-up umstellen.
13. Migration `user_bans` + Ban/Mute-Endpoints.
14. Login-Handler-Hook für Full-Ban; Posting-Handler-Hook für Mute.
15. `/admin/users`-Listen- und Detailseite.
16. Force-Logout, Restore-Thread.
17. `forum_state`-Tabelle + Maintenance-Mode + write-Handler-Hook.

Phase 4 — Audit-Integrität und CLI-Vervollständigung

18. Migration `prev_hash` + `row_hash` in `audit_log`. Insert-Pfad updaten (initial Backfill: `forum-admin audit rebuild` einmalig laufen lassen, schreibt die Kette für bestehende Zeilen — danach ist die Kette versiegelt).
19. `forum-admin audit verify`.
20. Optionaler 24h-Tokio-Task für externen Anker.
21. CLI-Subcommands `audit dump`, `audit verify`, `audit rebuild`, `user reset-password`, `user totp-reset`, `user force-logout`, `user unban`, `maintenance enable|disable`.

Jede Phase ist für sich shippable. Phase 1 ist die mit dem höchsten Sicherheitsgewinn pro Aufwand und sollte **vor dem ersten Hidden-Service-Launch** abgeschlossen sein.

## 5. Test-Strategie

- Unit-Tests für `require_step_up`, TOTP-Verifikation (inkl. ±1 Step), Hash-Ketten-Berechnung.
- Integration-Tests für Login-Flow mit TOTP, Lockout-Trigger, Ban-Reject im Posting-Pfad.
- CLI-Tests gegen eine Temp-DB, die alle Subcommands einmal durchexerziert.
- `forum-admin audit verify` als Pre-Deploy-Health-Check in der Deploy-Pipeline aufnehmen.

## 6. Bewusste Nicht-Ziele

- **Multi-Admin-Quorum** (n-of-m für destruktive Aktionen): wäre paranoider, aber für ein kleines Forum operativ zu sperrig.
- **Hardware-Token (WebAuthn)**: Tor Browser unterstützt WebAuthn nicht zuverlässig; daher TOTP.
- **IP-basiertes Rate-Limiting / Allowlisting**: nicht möglich auf Tor (alle Requests kommen von 127.0.0.1 / dem Tor-Daemon). Lockout passiert pro Username.
- **Email-basierte Account-Recovery**: bewusst keine Email gespeichert. Recovery läuft über Server-Operator + CLI.
