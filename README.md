# SIKEL — Sistem Informasi Kelurahan

## New network management module

The administrator dashboard now links to **Network Management** (`/admin/network`), which contains:

- **Traffic Engineering:** enter and save measured download/upload bandwidth values with a note; recent measurements are stored in SQLite.
- **MAC Address Management:** register devices, validate MAC address format, list device name/MAC/IP/type, and remove registry entries.
- **Wi-Fi Blocking:** mark registered devices as blocked or allowed in the SIKEL database.

### Important integration limitation

The block/unblock control currently changes the device's status in the SIKEL database only. It does **not** disconnect a device from a real Wi-Fi network. Similarly, traffic values are entered by an administrator; the application does not currently collect live router telemetry or discover connected devices. Real enforcement and live monitoring require a compatible router integration (such as MikroTik RouterOS or OpenWrt) and securely managed API credentials. Do not expose router credentials in frontend code.

## Run locally

1. Install Python 3.10 or newer.
2. Open a terminal in this `sikel` folder.
3. Install dependencies:

   ```bash
   python -m pip install -r requirements.txt
   ```

4. Start the application:

   ```bash
   python app.py
   ```

5. Open `http://127.0.0.1:5000`.

The existing demo administrator account is initialized by the original application:

- Email: `admin@sikel.local`
- Password: `Admin123!`

Change/remove demo credentials and replace the hardcoded Flask secret key before any deployment beyond a local demonstration. Do not publish a database containing real personal data.

## Database migration

The new `network_devices` and `traffic_records` tables are created automatically by `init_db()` when the application starts. Existing application/user records are retained.
