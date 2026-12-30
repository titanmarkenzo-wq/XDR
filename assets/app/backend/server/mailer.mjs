import 'dotenv/config'
import nodemailer from 'nodemailer'

export function isMailerConfigured() {
  return Boolean(process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS && process.env.SMTP_FROM)
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (character) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  })[character])
}

const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT || 587),
  secure: false,
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  }
})

export async function sendResetEmail(to, code, displayName) {
  if (!isMailerConfigured()) throw new Error('SMTP is not configured')
  const safeName = escapeHtml(displayName)
  await transporter.sendMail({
    from: process.env.SMTP_FROM,
    to,
    subject: 'XDR Platform — Password Reset Code',
    text: `Hi ${displayName},\n\nYour password reset code is: ${code}\n\nThis code expires in 15 minutes.\n\nIf you did not request this, ignore this email.`,
    html: `
      <h2>Password Reset</h2>
      <p>Hi <b>${safeName}</b>,</p>
      <p>Your reset code is:</p>
      <h1 style="letter-spacing:8px">${code}</h1>
      <p>Expires in <b>15 minutes</b>.</p>
      <p>If you did not request this, ignore this email.</p>
    `
  })
}
