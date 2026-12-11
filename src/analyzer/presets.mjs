/**
 * Everyday Consumer Scam & Safe Presets for 1-Click Live Demos
 */

export const DEMO_PRESETS = [
  {
    id: 'bank-kyc-smishing',
    label: 'Fake Bank KYC SMS',
    badge: 'Critical Scam',
    url: 'http://sbi-kyc-update-alert.xyz/verify',
    message:
      'URGENT: Dear customer, your SBI YONO account will be blocked today within 2 hours due to pending KYC. Update your PAN & OTP immediately at http://sbi-kyc-update-alert.xyz/verify or call helpline 9876543210.',
  },
  {
    id: 'parcel-customs-fee',
    label: 'Fake SpeedPost Delivery',
    badge: 'High Risk',
    url: 'https://indiapost.gov.in.parcel-track-pay.top/reschedule',
    message:
      'Your India Post package is on hold due to incomplete address. Pay Rs 25 redelivery fee within 24 hours to avoid parcel return: https://indiapost.gov.in.parcel-track-pay.top/reschedule',
  },
  {
    id: 'typosquat-paypal',
    label: 'Lookalike PayPal Link',
    badge: 'Typosquat',
    url: 'https://paypa1-security-check.click/login',
    message:
      'Unusual sign-in detected on your PayPal wallet. Confirm bank details immediately to prevent permanent suspension.',
  },
  {
    id: 'fake-electricity-cut',
    label: 'Electricity Disconnection Lure',
    badge: 'Social Eng.',
    url: '',
    message:
      'Dear consumer, your electricity power will be disconnected tonight at 9:30 PM because your previous month bill was not updated. Immediately call our electricity officer at 9123456780 and install QuickSupport.',
  },
  {
    id: 'official-ibm-safe',
    label: 'Official IBM SkillsBuild',
    badge: 'Safe Reference',
    url: 'https://skillsbuild.org/',
    message: 'Explore free cybersecurity courses and digital badges on IBM SkillsBuild.',
  },
];
