# PAAP v2 (Plain-English Guide)

This repository describes and demonstrates PAAP v2: a way for people to do an action **once** (like submitting a survey) **without logging in**, while still making sure only **eligible** people can do it.

Think of it like a “one-time anonymous pass” that proves you’re allowed, but doesn’t reveal who you are.

## The 3 roles (who does what)

- **Issuer** (the company): decides who is eligible and hands out a one-time “eligibility code”.
- **Service** (the anonymous app, like a survey product): accepts a valid anonymous pass once, then rejects repeats.
- **Client** (the person): uses a browser/app to turn the one-time code into an anonymous pass and then use it.

## What problem this solves

Example problem:
- A company wants an anonymous employee survey.
- The survey must be **employees-only**.
- Each employee should be able to submit **once**.
- The survey site should not learn which employee submitted which answers.

PAAP v2 makes that possible by separating “eligibility” from “submission”.

## The high-level idea (in one paragraph)

1) The company gives each eligible person a one-time **issuance code** (like a scratch-off code).  
2) The person’s browser turns that code into an **anonymous credential** using a blinding trick, so the issuer can’t recognize it later.  
3) The survey service checks the credential, records a “spent marker” so it can’t be reused, and returns a one-time **submission token**.  
4) The person uses the submission token to submit answers.

## What gets stored (and what does not)

Stored (recommended):
- **Issuance codes**: only as a hash, marked used/expired.
- **Spent markers** (“nullifiers”): a hash that proves a credential was used once.
- **Submission tokens**: short-lived, single-use.

Not stored (by design):
- No “employee identity → survey response” mapping.
- No need to store the issuance code in plaintext.

## Step-by-step: what each step does

### Step 0 — Issuer publishes public info
What you do: the client fetches Issuer information.  
What it accomplishes: gives the client what it needs to create a blinded request, and gives the Service what it needs to verify later using **public** information.

### Step 1 — Company distributes issuance codes (out of band)
What you do: the company gives a one-time code to each eligible person (email, HR portal, etc.).  
What it accomplishes: proves eligibility without requiring the survey site to know identity.

### Step 2 — Client requests issuance (blindly)
What you do: the client sends the issuance code plus a **blinded** value to the Issuer.  
What it accomplishes: the Issuer can approve “this person is eligible” without seeing the final credential.

### Step 3 — Client unblinds and creates a credential
What you do: the client takes the Issuer’s response and “unblinds” it.  
What it accomplishes: the client now holds an anonymous credential that is valid for a particular survey/context.

### Step 4 — Client redeems at the Service (one-time)
What you do: the client sends the credential to the Service with a `contextId` (like a survey ID).  
What it accomplishes:
- The Service verifies the credential using only public Issuer information.
- The Service computes a “spent marker” and stores it so this credential can’t be used twice.
- The Service issues a one-time submission token.

### Step 5 — Client submits the action using the submission token
What you do: the client submits survey answers with the submission token.  
What it accomplishes: the Service can accept exactly one submission per redeemed credential, without learning identity.

## A simple worked example (employee survey)

1) HR generates 1,000 issuance codes (one per employee) and sends them privately.  
2) Alice opens the survey website and pastes her issuance code.  
3) Alice’s browser contacts the Issuer to get a blinded approval, then unblinds it locally into a credential.  
4) The survey Service verifies the credential and gives Alice a submission token.  
5) Alice uses that token to submit answers.  
6) If Alice tries again, the Service rejects it because the spent marker already exists.

## “Anonymous” doesn’t mean “magic”

PAAP v2 is mainly about preventing the survey system from needing identity for eligibility and one-time use.

It does not automatically stop:
- network timing correlation (who submitted when)
- accidental logs (operators logging request bodies)
- re-identification from how results are published (small groups)

See `protocol/paapv2/SECURITY.md` for operational cautions.

## Try it (demo)

Run:
```bash
node examples/paapv2-separated-demo/run.js
```

Then:
- Open `http://127.0.0.1:4040`
- Copy an issuance code printed by the Issuer (your terminal)
- Click **One-click: Issue + Redeem**

