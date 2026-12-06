const express = require('express');
const crypto = require('crypto');
const { queueApplicationStatusEmail } = require('../queue/notificationWorker');

const router = express.Router();

/**
 * Verifies the HMAC signature Laravel sends on the
 * `X-DevBoard-Signature` header, so this endpoint can't be spoofed by
 * arbitrary third parties.
 */
function verifySignature(req) {
  const signature = req.get('X-DevBoard-Signature');
  const secret = process.env.NODE_LARAVEL_WEBHOOK_SECRET || '';

  if (!signature || !secret || !/^[a-f0-9]{64}$/i.test(signature)) return false;

  const expected = crypto
    .createHmac('sha256', secret)
    .update(JSON.stringify(req.body))
    .digest('hex');

  return crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected));
}

// POST /webhooks/application-status
// Called by Laravel when an application's status changes, so this service
// can email the applicant without Laravel needing to know SMTP details.
router.post('/application-status', (req, res) => {
  if (!verifySignature(req)) {
    return res.status(401).json({ message: 'Invalid webhook signature.' });
  }

  const { applicant_email: applicantEmail, status, job_title: jobTitle } = req.body;

  if (!applicantEmail || !status) {
    return res.status(422).json({ message: 'applicant_email and status are required.' });
  }

  queueApplicationStatusEmail({ applicantEmail, status, jobTitle });

  return res.status(202).json({ message: 'Notification queued.' });
});

module.exports = router;
