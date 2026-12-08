# RAHULMODZ OFFICIAL STORE

A mobile-friendly Node.js store starter with:
- Customer signup/login and order history
- Admin product add/remove
- Manual UPI payment instructions and payment screenshot upload
- Admin payment-proof review and approve/reject
- License key and download link released only after approval
- Telegram support link

## Requirements
- Node.js 20+
- A persistent server/storage (not a temporary serverless filesystem)

## Run locally
1. Install Node.js 20 or newer.
2. Copy `.env.example` to `.env`.
3. Set a long random `SESSION_SECRET`, a private `ADMIN_EMAIL`, and a strong `ADMIN_PASSWORD`.
4. Set `UPI_ID`, `UPI_NAME`, and `TELEGRAM_SUPPORT`.
5. Run:
   ```bash
   npm install
   npm start
   ```
6. Open `http://localhost:3000`.

The first start creates the admin account from the `.env` values. The admin login is at the same Login page.

## Deploy
Deploy to a Node.js host that supports persistent disk storage. Set all `.env.example` values as environment variables in the host dashboard. Set `NODE_ENV=production` and configure HTTPS. The app stores its SQLite database and payment screenshots in `data/` and `uploads/`; these directories must persist across restarts and deployments. Back them up.

## Manual payment workflow
1. Admin sets UPI ID in environment variables. To show a QR code, place your official QR image at `public/upi-qr.png` before deployment.
2. Customer creates an order and sees the UPI ID and amount.
3. Customer pays using their UPI app and uploads a JPG/PNG/WEBP screenshot.
4. Admin opens Admin, views the screenshot, and either rejects or approves.
5. To approve, admin must enter the license key and a valid HTTPS download URL. The user sees these only in their order history after approval.

## Important production checklist
- Use HTTPS and a strong unique session secret.
- Use a private admin email/password; never share `.env`.
- Configure host persistent disk and regular backups.
- Verify payments in your bank/UPI app before approving; screenshots alone are not proof of payment.
- Use HTTPS download links and only distribute products you have rights to sell.
- Add CSRF protection, email verification, password reset, audit logs, and an object-storage/private-file solution before large-scale production.
- This starter does not automatically connect to a payment gateway and does not verify UPI transactions automatically.
