'use strict';
// Creates (or resets) the admin account and adds sample pets if the table is empty.
//   ADMIN_EMAIL / ADMIN_PASSWORD from the environment are used when set.
//   Otherwise a random password is generated and written to .dev-admin-credentials (mode 600).
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const bcrypt = require('bcryptjs');
const config = require('../src/config');
const { db } = require('../src/db');

const email = (process.env.ADMIN_EMAIL || 'admin@example.test').toLowerCase();
let password = process.env.ADMIN_PASSWORD;
let generated = false;
if (!password) {
  if (config.isProd) throw new Error('Set ADMIN_PASSWORD when seeding in production.');
  password = crypto.randomBytes(18).toString('base64url');
  generated = true;
}
if (password.length < 12) throw new Error('ADMIN_PASSWORD must be at least 12 characters.');

const hash = bcrypt.hashSync(password, config.bcryptCost);
db.prepare(
  `INSERT INTO users (email, name, password_hash, role, created_at) VALUES (?, 'Administrator', ?, 'admin', ?)
   ON CONFLICT(email) DO UPDATE SET password_hash = excluded.password_hash, role = 'admin', failed_logins = 0, locked_until = NULL`
).run(email, hash, Date.now());

if (generated) {
  const file = path.join(__dirname, '..', '.dev-admin-credentials');
  fs.writeFileSync(file, `ADMIN_EMAIL=${email}\nADMIN_PASSWORD=${password}\n`, { mode: 0o600 });
  console.log(`Admin account ready. Credentials written to ${path.relative(process.cwd(), file)}`);
} else {
  console.log(`Admin account ready: ${email}`);
}

// ---------- Sample pets ----------
// Run `npm run seed -- --reset-pets` to replace existing pets (and their applications) with these.
const { savePhoto, deletePhoto } = require('../src/upload');
const resetPets = process.argv.includes('--reset-pets');
const petCount = db.prepare('SELECT COUNT(*) AS n FROM pets').get().n;

const PETS = [
  {
    name: 'Biscuit', species: 'dog', breed: 'Beagle', colour: 'Tricolour (tan, white & black)', age_months: 26, sex: 'male',
    size: 'medium', weight_kg: 11.5, energy: 'high', vaccinated: 1, neutered: 1, microchipped: 1, house_trained: 1,
    good_with_kids: 'yes', good_with_dogs: 'yes', good_with_cats: 'unknown', adoption_fee: 180,
    location: 'Dublin shelter', arrival_date: '2026-10-14', photo: 'biscuit.jpg',
    description: 'Biscuit came to us when his elderly owner moved into care. He is a classic beagle: nose to the ground, tail always wagging, and convinced every person he meets is a new best friend.\n\nHe walks well on a harness, knows sit, wait and paw, and settles nicely in the evening after a good walk.',
    temperament: 'Affectionate, curious, food-motivated. Will howl a little when left alone at first, so a home where someone is around for part of the day is ideal.',
    medical_notes: 'Fully vaccinated and flea/worm treated. Healthy weight; on a measured diet because he would eat all day if allowed.',
  },
  {
    name: 'Luna', species: 'cat', breed: 'Domestic shorthair', colour: 'Silver tabby', age_months: 14, sex: 'female',
    size: 'small', weight_kg: 3.6, energy: 'high', vaccinated: 1, neutered: 1, microchipped: 1, house_trained: 1,
    good_with_kids: 'yes', good_with_dogs: 'unknown', good_with_cats: 'yes', adoption_fee: 90,
    location: 'Dublin shelter', arrival_date: '2026-11-02', photo: 'luna.jpg',
    description: 'Luna was found as a stray kitten and raised in one of our foster homes. She is playful, chatty and loves wand toys, cardboard boxes and sunny windowsills.\n\nShe would suit an indoor home or one with a safe garden, ideally with someone who enjoys a daily play session.',
    temperament: 'Confident and sociable. Greets visitors at the door and likes to be in the same room as her people, though she is not a lap cat yet.',
    medical_notes: 'Spayed, vaccinated and microchipped. No known health issues.',
  },
  {
    name: 'Pepper', species: 'rabbit', breed: 'Holland Lop', colour: 'White and orange', age_months: 8, sex: 'female',
    size: 'small', weight_kg: 1.7, energy: 'medium', vaccinated: 1, neutered: 1, microchipped: 0, house_trained: 1,
    good_with_kids: 'yes', good_with_dogs: 'no', good_with_cats: 'unknown', adoption_fee: 60,
    location: 'Cork foster home', arrival_date: '2026-09-21', photo: 'pepper.jpg',
    description: 'Pepper is a gentle lop-eared bunny who loves exploring, flopping out after a run around and munching fresh herbs. She is litter trained and has lived free-roam in her foster home.\n\nRabbits are social, so she would love to go to a home with another neutered bunny, or we can help with bonding.',
    temperament: 'Calm and inquisitive. Enjoys gentle strokes on the forehead but prefers not to be picked up, so best with older or calm children.',
    medical_notes: 'Vaccinated against Myxomatosis and RVHD1/2, spayed. Needs unlimited hay and a large enclosure (at least 3m x 2m run).',
  },
  {
    name: 'Max', species: 'dog', breed: 'German Shepherd', colour: 'Black and tan', age_months: 84, sex: 'male',
    size: 'large', weight_kg: 34, energy: 'medium', vaccinated: 1, neutered: 1, microchipped: 1, house_trained: 1,
    good_with_kids: 'yes', good_with_dogs: 'yes', good_with_cats: 'no', adoption_fee: 120,
    location: 'Dublin shelter', arrival_date: '2026-08-30', photo: 'max.jpg',
    description: 'Max is a loyal, well-mannered gentleman whose family emigrated. He is fully house-trained, walks beautifully on the lead and loves a slow sniffy stroll followed by a long nap.\n\nHe has lived with older children and a friendly female dog. A home with a secure garden would suit him best.',
    temperament: 'Calm, devoted and a little reserved with strangers until he knows them. Very responsive to training.',
    medical_notes: 'Mild arthritis in his hips, managed with a daily joint supplement (we will provide the first month). Otherwise healthy.',
  },
  {
    name: 'Kiwi', species: 'bird', breed: 'Budgerigar', colour: 'Green and yellow', age_months: 12, sex: 'unknown',
    size: 'small', weight_kg: null, energy: 'high', vaccinated: 0, neutered: 0, microchipped: 0, house_trained: 0,
    good_with_kids: 'yes', good_with_dogs: 'unknown', good_with_cats: 'no', adoption_fee: 25,
    location: 'Galway foster home', arrival_date: '2026-11-18', photo: 'kiwi.jpg',
    description: 'Kiwi is a cheerful young budgie who chirps along to music and is learning to step up onto a finger. Comes with a spacious flight cage, perches and toys.\n\nBudgies are flock birds, so Kiwi would be happiest with a budgie companion or an owner who is home a lot.',
    temperament: 'Bright, vocal and curious. Becoming more confident with hand-taming every week.',
    medical_notes: 'Checked by an avian vet on arrival; healthy. Birds do not need vaccinations.',
  },
  {
    name: 'Mochi', species: 'cat', breed: 'Ragdoll', colour: 'Seal point', age_months: 40, sex: 'male',
    size: 'medium', weight_kg: 6.2, energy: 'low', vaccinated: 1, neutered: 1, microchipped: 1, house_trained: 1,
    good_with_kids: 'yes', good_with_dogs: 'yes', good_with_cats: 'yes', adoption_fee: 120,
    location: 'Dublin shelter', arrival_date: '2026-10-05', photo: 'mochi.jpg',
    description: 'Mochi is a true Ragdoll: he goes floppy when you pick him up and follows you from room to room. He lived happily with a calm dog and another cat in his previous home.\n\nHe is an indoor cat and would suit almost any calm household, including first-time cat owners.',
    temperament: 'Laid-back, gentle and very cuddly. Loves being brushed.',
    medical_notes: 'Neutered, vaccinated, microchipped. Long coat needs brushing two or three times a week.',
  },
  {
    name: 'Bella', species: 'dog', breed: 'Golden Retriever', colour: 'Golden', age_months: 30, sex: 'female',
    size: 'large', weight_kg: 27, energy: 'high', vaccinated: 1, neutered: 1, microchipped: 1, house_trained: 1,
    good_with_kids: 'yes', good_with_dogs: 'yes', good_with_cats: 'yes', adoption_fee: 200,
    location: 'Kildare foster home', arrival_date: '2026-11-10', photo: 'bella.jpg',
    description: 'Bella is a sunny, people-loving golden who adores swimming, fetch and meeting everyone in the park. She has lived with young children and a cat in her foster home without any issues.\n\nShe needs at least an hour of exercise a day and would love an active family.',
    temperament: 'Friendly, eager to please, a little bouncy when excited. Responds really well to reward-based training.',
    medical_notes: 'Spayed, vaccinated and microchipped. Hips scored and healthy.',
  },
  {
    name: 'Oscar', species: 'dog', breed: 'Border Collie', colour: 'Black and white', age_months: 18, sex: 'male',
    size: 'medium', weight_kg: 17, energy: 'high', vaccinated: 1, neutered: 1, microchipped: 1, house_trained: 1,
    good_with_kids: 'no', good_with_dogs: 'yes', good_with_cats: 'no', adoption_fee: 160,
    location: 'Wicklow farm foster', arrival_date: '2026-07-22', photo: 'oscar.jpg',
    description: 'Oscar is a brilliant, high-drive young collie who was too much for a city apartment. He learns tricks in minutes and lives for agility, frisbee and long hikes.\n\nHe needs an experienced adult-only home, ideally rural, with lots of mental and physical exercise.',
    temperament: 'Clever, focused and loyal. Can try to herd children and cats, which is why he needs an adult-only home.',
    medical_notes: 'Neutered, vaccinated, microchipped. In excellent condition.',
  },
  {
    name: 'Shadow', species: 'cat', breed: 'Domestic shorthair', colour: 'Black', age_months: 72, sex: 'female',
    size: 'medium', weight_kg: 4.3, energy: 'low', vaccinated: 1, neutered: 1, microchipped: 1, house_trained: 1,
    good_with_kids: 'unknown', good_with_dogs: 'no', good_with_cats: 'no', adoption_fee: 0,
    location: 'Dublin shelter', arrival_date: '2026-06-03', photo: 'shadow.jpg',
    description: 'Shadow has been with us the longest and is still waiting for her sofa. She is shy at first but once she trusts you she purrs loudly, kneads blankets and sleeps on the end of the bed.\n\nShe would like to be the only pet in a quiet, adult home. Her adoption fee is waived.',
    temperament: 'Gentle and sensitive. Needs a few weeks of patience to settle, then very loving.',
    medical_notes: 'Spayed, vaccinated, microchipped. Had two teeth removed in 2026; eats wet and dry food fine.',
  },
];

if (resetPets || petCount === 0) {
  const FIELDS = [
    'name', 'species', 'breed', 'colour', 'age_months', 'sex', 'size', 'weight_kg', 'energy', 'vaccinated', 'neutered',
    'microchipped', 'house_trained', 'good_with_kids', 'good_with_dogs', 'good_with_cats', 'temperament',
    'medical_notes', 'adoption_fee', 'location', 'arrival_date', 'description',
  ];
  if (resetPets) {
    for (const { photo } of db.prepare('SELECT photo FROM pets WHERE photo IS NOT NULL').all()) deletePhoto(photo);
    db.exec('DELETE FROM pets');
  }
  const ins = db.prepare(
    `INSERT INTO pets (${FIELDS.join(', ')}, photo, status, created_at) VALUES (${FIELDS.map(() => '?').join(', ')}, ?, 'available', ?)`
  );
  const now = Date.now();
  PETS.forEach((pet, i) => {
    const buffer = fs.readFileSync(path.join(__dirname, '..', 'seed-photos', pet.photo));
    const saved = savePhoto({ buffer });
    if (saved.error) throw new Error(`${pet.photo}: ${saved.error}`);
    ins.run(...FIELDS.map((f) => pet[f]), saved.name, now - i * 1000);
  });
  console.log(`${PETS.length} sample pets ${resetPets ? 'reset' : 'added'} with photos.`);
} else {
  console.log(`Pets already exist (${petCount}); left unchanged. Use "npm run seed -- --reset-pets" to replace them.`);
}
