'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const {
  checkoutItems,
  orderTotals,
  paidTransactionMatches,
  validPaystackSignature,
  validPromoCode,
  paymentCallbackUrl,
  pool
} = require('../server');

test.after(async () => {
  await pool.end();
});

test('checkout items use server catalog data instead of client prices', () => {
  const [item] = checkoutItems([{ id: 1, color: 'Ruby Red', quantity: 2, price: 0, name: 'Forged item' }]);

  assert.equal(item.name, 'Bloom Rose Suction Massager');
  assert.equal(item.priceMinor, 1000);
  assert.equal(item.quantity, 2);

  const products = checkoutItems([
    { id: 2, color: 'Pink', quantity: 1 },
    { id: 3, color: 'Pink and White', quantity: 1 }
  ]);
  assert.deepEqual(products.map(({ id, name, priceMinor }) => ({ id, name, priceMinor })), [
    { id: 2, name: 'Pulse Wand Massager', priceMinor: 20000 },
    { id: 3, name: 'Duo Dual-Stimulation Massager', priceMinor: 25000 }
  ]);
});

test('checkout rejects invalid colors and quantities', () => {
  assert.equal(checkoutItems([null]), null);
  assert.equal(checkoutItems([{ id: 1, color: 'Unknown', quantity: 1 }]), null);
  assert.equal(checkoutItems([{ id: 2, color: 'Ruby Red', quantity: 1 }]), null);
  assert.equal(checkoutItems([{ id: 4, color: 'Pink', quantity: 1 }]), null);
  assert.equal(checkoutItems([{ id: 1, color: 'Ruby Red', quantity: 1.5 }]), null);
  assert.equal(checkoutItems([{ id: 1, color: 'Ruby Red', quantity: 51 }]), null);
});

test('order totals use GHS minor units without estimated tax', () => {
  assert.deepEqual(orderTotals(checkoutItems([{ id: 1, color: 'Ruby Red', quantity: 1 }]), ''), {
    subtotalMinor: 1000,
    discountMinor: 0,
    taxMinor: 0,
    amountMinor: 1000,
    currency: 'GHS'
  });
});

test('WELCOME10 discount and promo validation are calculated on the server', () => {
  const items = checkoutItems([{ id: 1, color: 'Blush Pink', quantity: 2 }]);
  assert.deepEqual(orderTotals(items, 'WELCOME10'), {
    subtotalMinor: 2000,
    discountMinor: 200,
    taxMinor: 0,
    amountMinor: 1800,
    currency: 'GHS'
  });
  assert.equal(validPromoCode('WELCOME10'), true);
  assert.equal(validPromoCode('WELCOME100'), false);
});

test('payment is accepted only when Paystack reference, amount, currency, and email match', () => {
  const order = {
    payment_reference: 'wr-test-reference',
    amount_minor: 4212,
    currency: 'GHS',
    customer_email: 'customer@example.com'
  };
  const transaction = {
    status: 'success',
    reference: 'wr-test-reference',
    amount: 4212,
    currency: 'GHS',
    customer: { email: 'CUSTOMER@example.com' }
  };

  assert.equal(paidTransactionMatches(order, transaction), true);
  assert.equal(paidTransactionMatches(order, { ...transaction, amount: 4211 }), false);
  assert.equal(paidTransactionMatches(order, { ...transaction, currency: 'NGN' }), false);
  assert.equal(paidTransactionMatches(order, { ...transaction, reference: 'other-reference' }), false);
  assert.equal(paidTransactionMatches(order, { ...transaction, customer: { email: 'other@example.com' } }), false);
  assert.equal(paidTransactionMatches(order, { ...transaction, status: 'abandoned' }), false);
});

test('webhook signature is verified against the raw request body', () => {
  const secret = 'sk_test_example_secret';
  const rawBody = Buffer.from('{"event":"charge.success"}');
  const signature = crypto.createHmac('sha512', secret).update(rawBody).digest('hex');

  assert.equal(validPaystackSignature(rawBody, signature, secret), true);
  assert.equal(validPaystackSignature(Buffer.from('{"event":"charge.failed"}'), signature, secret), false);
  assert.equal(validPaystackSignature(rawBody, 'forged', secret), false);
});

test('Paystack callback URL is derived from an HTTPS app base URL', () => {
  const previousAppUrl = process.env.APP_BASE_URL;
  const previousRenderUrl = process.env.RENDER_EXTERNAL_URL;
  const previousCallbackUrl = process.env.PAYSTACK_CALLBACK_URL;
  process.env.APP_BASE_URL = 'https://store.example.com';
  delete process.env.RENDER_EXTERNAL_URL;
  delete process.env.PAYSTACK_CALLBACK_URL;

  assert.equal(
    paymentCallbackUrl(),
    'https://store.example.com/api/payments/paystack/callback'
  );

  if (previousAppUrl === undefined) delete process.env.APP_BASE_URL;
  else process.env.APP_BASE_URL = previousAppUrl;
  if (previousRenderUrl === undefined) delete process.env.RENDER_EXTERNAL_URL;
  else process.env.RENDER_EXTERNAL_URL = previousRenderUrl;
  if (previousCallbackUrl === undefined) delete process.env.PAYSTACK_CALLBACK_URL;
  else process.env.PAYSTACK_CALLBACK_URL = previousCallbackUrl;
});