// Load environment variables first
require('dotenv').config();

const functions = require('@google-cloud/functions-framework');
const crypto = require('crypto');

// Initialize Stripe with error handling
let stripe;
try {
  if (!process.env.STRIPE_SECRET_KEY) {
    console.warn('⚠️ STRIPE_SECRET_KEY not found in environment variables');
    console.warn('⚠️ Stripe functionality will be limited');
  } else {
    stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);
    console.log('✅ Stripe initialized successfully');
  }
} catch (error) {
  console.error('❌ Error initializing Stripe:', error.message);
}

// Webhook endpoint secret from Stripe CLI
const WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET;

/**
 * Verifies the Stripe webhook signature
 */
function verifyStripeSignature(payload, signature, secret) {
  try {
    const elements = signature.split(',');
    const signatureHash = elements.find(element => element.startsWith('v1='));
    
    if (!signatureHash) {
      throw new Error('No valid signature hash found');
    }
    
    const hash = signatureHash.split('=')[1];
    
    const expectedHash = crypto
      .createHmac('sha256', secret)
      .update(payload, 'utf8')
      .digest('hex');
    
    return crypto.timingSafeEqual(
      Buffer.from(hash, 'hex'),
      Buffer.from(expectedHash, 'hex')
    );
  } catch (error) {
    console.error('Signature verification error:', error);
    return false;
  }
}

/**
 * Main webhook handler function
 */
functions.http('stripeWebhook', async (req, res) => {
  console.log('🎯 Webhook received!', new Date().toISOString());
  
  // Only accept POST requests
  if (req.method !== 'POST') {
    console.warn(`❌ Method ${req.method} not allowed`);
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const signature = req.get('stripe-signature');
  const rawBody = req.rawBody || req.body;

  console.log('📝 Processing webhook event...');
  
  let event;
  try {
    event = JSON.parse(rawBody);
    console.log(`✅ Event parsed: ${event.type} (${event.id})`);
  } catch (error) {
    console.error('❌ Error parsing event:', error);
    return res.status(400).json({ error: 'Invalid JSON payload' });
  }

  // Verify signature if we have the secret
  if (WEBHOOK_SECRET && signature) {
    if (!verifyStripeSignature(rawBody, signature, WEBHOOK_SECRET)) {
      console.error('❌ Invalid webhook signature');
      return res.status(403).json({ error: 'Invalid signature' });
    }
    console.log('✅ Signature verified');
  } else {
    console.log('⚠️ No signature verification (missing secret or signature)');
  }

  // Process different event types
  console.log(`🔄 Processing event: ${event.type}`);
  
  try {
    switch (event.type) {
      case 'customer.subscription.created':
        console.log('🆕 New subscription created!', {
          subscriptionId: event.data.object.id,
          customerId: event.data.object.customer,
          status: event.data.object.status,
          planId: event.data.object.items.data[0]?.price?.id
        });
        break;
        
      case 'customer.subscription.updated':
        console.log('📝 Subscription updated!', {
          subscriptionId: event.data.object.id,
          status: event.data.object.status,
          customerId: event.data.object.customer
        });
        break;
        
      case 'customer.subscription.deleted':
        console.log('🗑️ Subscription deleted!', {
          subscriptionId: event.data.object.id,
          customerId: event.data.object.customer
        });
        break;
        
      case 'invoice.payment_succeeded':
        console.log('💳 Payment succeeded!', {
          invoiceId: event.data.object.id,
          subscriptionId: event.data.object.subscription,
          amount: event.data.object.amount_paid / 100, // Convert from cents
          currency: event.data.object.currency
        });
        break;
        
      case 'invoice.payment_failed':
        console.log('❌ Payment failed!', {
          invoiceId: event.data.object.id,
          subscriptionId: event.data.object.subscription,
          amount: event.data.object.amount_due / 100, // Convert from cents
          currency: event.data.object.currency
        });
        break;
        
      case 'customer.deleted':
        console.log('🗑️ Customer deleted!', {
          customerId: event.data.object.id,
          email: event.data.object.email
        });
        break;
        
      default:
        console.log('ℹ️ Unhandled event type:', event.type);
        console.log('📄 Event data:', JSON.stringify(event.data.object, null, 2));
        break;
    }
  } catch (error) {
    console.error('❌ Error processing event:', error);
    return res.status(500).json({ error: 'Event processing failed' });
  }

  // Send success response to Stripe
  console.log('✅ Webhook processed successfully');
  console.log('─'.repeat(50)); // Visual separator for next event
  
  res.status(200).json({ 
    message: 'Webhook processed successfully',
    eventId: event.id,
    eventType: event.type,
    timestamp: new Date().toISOString()
  });
});

console.log('🚀 Webhook function loaded and ready!');
console.log('💡 Environment check:');
console.log('  - STRIPE_SECRET_KEY:', process.env.STRIPE_SECRET_KEY ? '✅ Set' : '❌ Missing');
console.log('  - STRIPE_WEBHOOK_SECRET:', process.env.STRIPE_WEBHOOK_SECRET ? '✅ Set' : '❌ Missing (will be set by Stripe CLI)');