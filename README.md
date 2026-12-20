# SendText

Send text anywhere without an email address or phone number.

Write a message, get an 8-character code, and share it. The recipient enters the code to read the message.

- **End-to-end encrypted:** text is encrypted in the browser with AES-256-GCM, using a key derived from the code. The code never reaches the server.
- **Expiring:** messages are deleted after 10 minutes, 1 hour, 1 day or 7 days, or right after the first read.
- **Optional password:** the receiver needs the code and the password. The password is part of the encryption key and never reaches the server.
- **QR code:** scan the share link with a phone, or download the QR image.
- **Read status:** the Sent tab shows whether each message has been opened, and how many times.
- **Delete now:** the sender can remove a message from the server before it expires.
- **No account:** no sign-up, email, phone number or cookies.

## Run

Requires Node.js 18 or newer. There are no dependencies to install.

```bash
npm start
```

Open http://localhost:3000. Set the `PORT` environment variable to use another port.

Encryption uses the browser's Web Crypto API, which only works on `https://` or `http://localhost`. Serve the app over HTTPS when you deploy it.

## Structure

- `server.js`: HTTP server and API. It stores encrypted messages in `data/messages.json`.
- `public/`: the web page (`index.html`, `styles.css`, `app.js`, `sanitize.js`). `public/vendor/qrcode.js` is [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) (MIT).
