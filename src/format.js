'use strict';
// Small display helpers exposed to templates as `fmt`.

function age(months) {
  const y = Math.floor(months / 12);
  const m = months % 12;
  if (!y) return `${m} month${m === 1 ? '' : 's'}`;
  return m ? `${y} yr ${m} mo` : `${y} year${y === 1 ? '' : 's'}`;
}

function ageGroup(months) {
  if (months < 12) return 'Young';
  if (months < 84) return 'Adult';
  return 'Senior';
}

const LABELS = {
  small: 'Small', medium: 'Medium', large: 'Large', xlarge: 'Extra large',
  low: 'Low', high: 'High', male: 'Male', female: 'Female', unknown: 'Unknown',
  dog: 'Dog', cat: 'Cat', rabbit: 'Rabbit', bird: 'Bird', other: 'Other',
  house: 'House', apartment: 'Apartment', farm: 'Farm / rural',
  yes: 'Yes', no: 'No',
  available: 'Available', pending: 'Pending', adopted: 'Adopted',
  approved: 'Approved', rejected: 'Rejected', withdrawn: 'Withdrawn',
};
const label = (v) => LABELS[v] ?? v;

function date(value) {
  if (!value) return '';
  const d = typeof value === 'number' ? new Date(value) : new Date(`${value}T00:00:00Z`);
  return d.toLocaleDateString('en-IE', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });
}

const fee = (n) => (n ? `€${n}` : 'Free');

function daysSince(isoDate) {
  if (!isoDate) return null;
  return Math.max(0, Math.floor((Date.now() - Date.parse(`${isoDate}T00:00:00Z`)) / 86_400_000));
}

module.exports = { age, ageGroup, label, date, fee, daysSince };
