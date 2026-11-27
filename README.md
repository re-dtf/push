# reDTF Push

Сервис push-уведомлений для Android-приложения [reDTF](https://github.com/re-dtf/client). Веб-версия использует Web Push самого DTF и в этом сервисе не нуждается.

## Архитектура

```text
Android (Capacitor) ──POST /v1/devices──▶ Реестр (CF Worker + D1; зеркало для РФ — Yandex API Gateway)
VPS-отправитель     ◀──GET /v1/changes─── Реестр
ws-sio.dtf.ru       ──mobile:{userHash}─▶ VPS-отправитель ──FCM HTTP v1──▶ телефон
```

- **Реестр** (`src/registry/`) — Cloudflare Worker + D1. Хранит связь `userHash → FCM-токен`, выдаёт устройству `{ id, secret }` для безопасного удаления/ротации, ежедневно переводит неактивные записи (>30 дней) в удалённые и физически чистит удалённые записи старше 14 дней.
- **Отправитель** (`src/sender/`) — Node 22+ без внешних зависимостей. Слушает `wss://ws-sio.dtf.ru` (`mobile:{userHash}`), склеивает всплески за 2 секунды, шлёт в FCM HTTP v1 с ограничением параллелизма (подпись JWT RS256 через `node:crypto`), чистит мёртвые токены (`UNREGISTERED` → `POST /v1/gone`). При 429 и 5xx от FCM делает один повтор, ожидая паузу вне слота параллелизма: DTF пропущенные события не присылает. События канала без текста (служебные) пушей не порождают. Входящие порты на VPS не нужны.
- **Проверка токенов**: регистрация анонимна, поэтому отправитель подписывается на канал `userHash` только после того, как токен прошёл пробную отправку (`validate_only`). Негодные токены удаляются из реестра. Токены чужого проекта Firebase (`SENDER_ID_MISMATCH`) и прочие отказы отбрасываются только в памяти отправителя, чтобы ошибка ключа на VPS не стёрла реестр; суточный снимок проверяет их заново. Проверенные устройства отправитель помнит между перезапусками (`/var/lib/redtf-push/trusted.json`, только хеши `id` + токена).
- **Лимиты**: публичные маршруты и записи в D1 ограничены по клиенту (IPv4, IPv6 по /64 и /48) и общим потолком под суточную квоту бесплатного D1 (`wrangler.jsonc`); новые записи ограничены ещё и за сутки (`DAILY_CREATE_LIMIT` в `src/registry/api.ts`).
- **Приватность**: токены сессии DTF сюда не попадают. Журнал запросов и трассировки Cloudflare выключены; в логах реестра и отправителя только счётчики и HTTP-коды, без IP, `userHash`, id устройств, FCM-токенов и текстов уведомлений. Для суточного лимита D1 хранит не адрес, а HMAC от суток и адреса (ключ — `SENDER_SECRET`); счётчики прошедших суток удаляет cron.

## Контракт для приложения

- `POST /v1/devices` — `{ userHash, token, platform: 'android', types?, id?, secret? }` → `{ id, secret }`. Сохранённые `id` и `secret` передавать всегда, когда они есть, а после каждого ответа `200` заменять их пришедшими: если запись успели вычистить, реестр молча заведёт новую с другим `id`, и удаление по старому вернёт `404`, оставив новую запись получать пуши. Запрос заменяет запись целиком: `types` передавать при каждом обновлении, без него фильтр сбрасывается на «все уведомления».
- **Обновлять регистрацию при запуске приложения, но не чаще раза в сутки**, и при каждой смене FCM-токена или аккаунта. Запись, которую не обновляли 30 дней, реестр считает брошенной и удаляет: без обновления пуши перестанут приходить через месяц.
- `403` на запрос с `id` — запись перехвачена или пересоздана: забыть `id` и `secret` и зарегистрироваться заново без них.
- `POST /v1/devices/{id}/delete` — `{ secret }` → `{ ok: true }`. `404` тоже считать успехом: запись уже вычищена.
- `429` — повторить позже (с паузой), не сразу. Его получают и обновление, и удаление: общий потолок записей один на всех. Новая запись может получить `429` до конца суток UTC (суточный лимит на адрес), поэтому `id` и `secret` нельзя терять без нужды.
- `5xx` — так же, как `429`: повторить позже. Зеркало ведёт в ту же базу, поэтому переходить на него стоит только при сетевой ошибке или тайм-ауте.
- Нажатие на пуш: путь reDTF в `data.url` (`/post/{id}?comment={id}`, `/post/{id}` или `/notifications`).
- Каналы Android создаёт приложение, отправитель выбирает канал по виду уведомления: `dtf_replies` (ответы и упоминания), `dtf_reactions`, `dtf_subscriptions` (новые посты), `dtf_notifications` (всё остальное, он же канал по умолчанию в манифесте). Если такого канала в приложении ещё нет, FCM берёт канал по умолчанию.
- `tag` — `n:{id уведомления DTF}:{type}:{id комментария или поста}`, недостающее число — `0`; без обоих id тега нет. Пуш с тем же тегом заменяет показанный. Видимость на экране блокировки — всегда `PRIVATE`.

## Разработка и проверка

Нужен Node.js >= 22.18:

```sh
npm install
npm test
npm run check
```

## Развёртывание

### 1. Firebase

1. Откройте проект в [Firebase Console](https://console.firebase.google.com/).
2. **Android-приложения** (для клиента `reDTF`):
   - **Project Overview** → **Add app** → **Android**.
   - Добавьте **два** приложения (у debug-сборки в `android/app/build.gradle` стоит `applicationIdSuffix '.debug'`):
     1. `org.redtf.app` (release);
     2. `org.redtf.app.debug` (debug).
   - После добавления обоих скачайте единый `google-services.json` (внутри будут оба пакета; он кладётся в `android/app/google-services.json` клиента reDTF).
3. **Ключ сервисного аккаунта** (только для VPS):
   - **Project settings** (шестерёнка) → **Service accounts** → **Generate new private key** (JSON).
   - Никогда не коммитьте этот JSON и не кладите в APK/SPA.
4. Убедитесь, что **Firebase Cloud Messaging API (V1)** включён (**Project settings** → **Cloud Messaging**).

### 2. Реестр (Cloudflare Worker + D1)

```sh
npx wrangler login
npx wrangler d1 create redtf-push
```

1. Скопируйте выданный `database_id` в `wrangler.jsonc`.
2. Привяжите отдельный поддомен в `wrangler.jsonc` (`"routes": [{ "pattern": "push.redtf.org", "custom_domain": true }]`), чтобы на нём не было другого трафика (`workers_dev` уже выключен).
3. Сгенерируйте секрет отправителя (`openssl rand -hex 32`) и запишите его в Worker:
   ```sh
   npx wrangler secret put SENDER_SECRET
   ```
4. Примените миграцию и задеплойте:
   ```sh
   npm run db:migrate:remote
   npm run deploy:registry
   ```
5. Проверьте: `curl https://push.redtf.org/health` → `{"ok":true}`.

### 3. Запасное зеркало для РФ (Yandex API Gateway)

1. Сгенерируйте секрет зеркала (`openssl rand -hex 24`) и запишите его в Worker: `npx wrangler secret put MIRROR_SECRET`. Шаг **обязательный**: по секрету реестр узнаёт шлюз и берёт IP клиента из `X-Real-Remote-Address`, иначе лимиты считались бы по адресам самого шлюза.
2. В консоли Yandex Cloud → **API Gateway** → **Создать API-шлюз**.
3. Вставьте спецификацию из [yandex-gateway.yaml](yandex-gateway.yaml) без правок и в разделе «Управление переменными» задайте `REGISTRY_HOST` — поддомен воркера (например, `push.redtf.org`) и `MIRROR_SECRET` — секрет из шага 1.
4. Шлюз проксирует только публичные маршруты (`/health`, `/v1/devices`, `/v1/devices/{id}/delete`) с проверкой формата `{id}`; маршруты отправителя наружу не выставляются.
5. Проверьте: `curl https://<id>.apigw.yandexcloud.net/health` → `{"ok":true}`.
6. Проверьте запись через шлюз: `curl -X POST -H 'Content-Type: application/json' -d '{}' https://<id>.apigw.yandexcloud.net/v1/devices` → `400 Invalid userHash`. Ответ `415` значит, что шлюз не передал `Content-Type`. Новое значение переменной шлюза применяется примерно через минуту после сохранения; `wrangler secret put` старое значение не показывает, поэтому при сомнениях задайте секрет заново в обоих местах.

### 4. Отправитель (VPS, Debian 13)

Отправителю нужен только Node: внешних зависимостей нет, `npm` на сервере не нужен.

1. Система (под root, вход уже по SSH-ключу):
   ```sh
   apt update && apt full-upgrade -y
   apt install -y ufw unattended-upgrades curl xz-utils
   dpkg-reconfigure -plow unattended-upgrades
   ufw default deny incoming && ufw allow OpenSSH && ufw enable
   ```
   Отключите вход по паролю: в `/etc/ssh/sshd_config` поставьте `PasswordAuthentication no`, затем `systemctl restart ssh`. Проверьте вход по ключу в **новом** окне, не закрывая текущее.
2. Swap 1 ГБ (для VPS с 512 МБ RAM):
   ```sh
   fallocate -l 1G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
   echo '/swapfile none swap sw 0 0' >> /etc/fstab
   ```
3. Node (текущая LTS, не ниже 22.18) из официального архива, только бинарник:
   ```sh
   V=v24.11.1   # подставьте текущую LTS с https://nodejs.org
   cd /tmp && curl -fsSLO https://nodejs.org/dist/$V/node-$V-linux-x64.tar.xz && curl -fsSLO https://nodejs.org/dist/$V/SHASUMS256.txt
   grep " node-$V-linux-x64.tar.xz\$" SHASUMS256.txt | sha256sum -c -
   tar -xJf node-$V-linux-x64.tar.xz && install -m 755 node-$V-linux-x64/bin/node /usr/local/bin/node && node -v
   ```
4. Пользователь сервиса и каталоги:
   ```sh
   useradd --system --no-create-home --shell /usr/sbin/nologin redtf-push
   mkdir -p /opt/redtf-push/src /etc/redtf-push
   ```
5. Файлы с локальной машины (из корня репозитория; `scp` есть и в Windows):
   ```sh
   scp -r src/sender root@<vps>:/opt/redtf-push/src/
   scp package.json root@<vps>:/opt/redtf-push/
   scp deploy/redtf-push.service root@<vps>:/etc/systemd/system/
   scp deploy/redtf-push.env.example root@<vps>:/etc/redtf-push/sender.env
   scp <ключ сервисного аккаунта>.json root@<vps>:/etc/redtf-push/firebase-sa.json
   scp <файл с SENDER_SECRET> root@<vps>:/etc/redtf-push/sender-secret
   ```
   `sender-secret` — тот же секрет, что в `wrangler secret put SENDER_SECRET`, одной строкой. Если он потерян, задайте новый в обоих местах. В `sender.env` проверьте `REGISTRY_URL`.
6. Права и запуск:
   ```sh
   chown -R root:root /opt/redtf-push /etc/redtf-push
   chmod 700 /etc/redtf-push && chmod 600 /etc/redtf-push/*
   systemctl daemon-reload
   systemctl enable --now redtf-push
   journalctl -u redtf-push -f
   ```
   Всё принадлежит root: секреты systemd отдаёт сервису через `LoadCredential=`. Кэш проверенных устройств systemd создаст в `/var/lib/redtf-push` (`StateDirectory=`). В журнале в течение минуты должна появиться строка `registry_snapshot`. Если меняете проект Firebase, удалите `/var/lib/redtf-push/trusted.json`: токены старого проекта нужно проверить заново.
7. Обновление: снова скопируйте `src/sender` и выполните `systemctl restart redtf-push`.
8. Проверьте изоляцию: `systemd-analyze security redtf-push`. Если сервис падает с `EPERM`, Node понадобился системный вызов вне `@system-service`. Чтобы узнать какой, временно закомментируйте `SystemCallErrorNumber=`: процесс будет убит `SIGSYS`, и имя вызова появится в `journalctl -k`. Добавьте его в `SystemCallFilter=` и верните строку.
