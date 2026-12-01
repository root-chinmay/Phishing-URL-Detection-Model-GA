# Batch URL Tester — Read This First (Instructions for the AI Coding Agent)

## What you are building
A new **"Batch Test"** tab in the existing React/Vite website. The user uploads a CSV of URLs
(500–20,000 rows), the app scores every URL with the **existing live detector**
`analyzeUrlClient()` in `src/engine/urlDetector.ts`, and the user downloads:

1. a **results CSV**: each URL, its original label (benign / phishing / unknown), and our predicted phishing-risk percentage, plus diagnostic columns
2. a **summary CSV** with confusion-matrix metrics, when labels are available

This replaces the manual process of pasting hundreds of URLs into the scanner one by one.

**Purpose:** this is a *measurement tool*. It must report what the detector does today,
exactly as the live Scanner tab would. It must NOT change, tune, or "improve" the detector.

## Read the files in this order
1. `00_README_AGENT.md` (this file): rules and boundaries
2. `01_SPEC.md`: what the feature must do (inputs, outputs, metrics, UI)
3. `02_PLAN_AND_TESTS.md`: which files to create or edit, step order, verification

## Hard rules
1. **Branch check first.** Run `git branch --show-current`. If it prints `main`, STOP and tell the user.
   Work only on the current feature branch. Do **not** run `git commit`, `git push`, `git merge`,
   or `push_to_github.sh`. The human does all Git operations.
2. **Do NOT modify** any of these:
   - `src/engine/urlDetector.ts` (the thing being measured; it is import-only)
   - `src/server/**`, `api/**`, `vercel.json`
   - `src/components/ScannerPanel.tsx`, `AdversarialLab.tsx`, `BenchmarkReports.tsx`,
     `QRQuishingModal.tsx`, `MobileSimulatorModal.tsx`
   - anything Python (`src/**/*.py`, `scripts/*.py`, `tests/*.py`), `models/**`, `data/**`, `reports/**`
   - `package.json` dependencies and `package-lock.json` (**no new npm packages**; write the CSV parser yourself)
3. **Files you MAY create or edit:** only those listed in `02_PLAN_AND_TESTS.md` §1.
4. **Preserve existing behaviour.** The Scanner, Adversarial Lab, Benchmarks, QR and Mobile features
   must look and work exactly as before. Only a new tab button and a new panel are added.
5. **Keep it simple and readable.** Small pure functions, clear names, comments where logic is non-obvious.
   Match the existing Tailwind dark style (`bg-slate-950`, `slate-900` cards, `lucide-react` icons).
6. **Before you change anything**, run `npm run lint` and `npm run build` and record whether they
   pass. If they already fail, note the pre-existing errors. Your changes must add **no new** errors.
7. Do not invent metrics. If the labels are unknown, report "N/A", never 0%.

## When you finish, report back with
- the list of files created and modified (with a 1-line purpose each)
- the output of `npm run lint`, `npm run build`, and `npx tsx scripts/verify_batch_tester.ts`
- the result of acceptance test **AT-5** in `02_PLAN_AND_TESTS.md` (the class counts)
- anything you were unsure about or chose to leave out
