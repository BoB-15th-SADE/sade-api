# Bulk off/on comparison

worktree `C:\Users\gayoung\AppData\Local\Temp\claude\s\168966830630\scratchpad\bulk\tree-40016d1` commit `40016d19ac6824edee107525e7ef6b66886b8fe9`. Time: median of 3 fresh-process scans per mode (1 when the base scan takes over 60 s); memory: max peak working set. Δ is each language-on mode against the base (all flags 0).

| repo | category | languages | routes | http edges | service links | diffs by class (N / S / P) | time Δ% N / S / P | mem Δ% N / S / P | base s | runs | pass |
|---|---|---|---|---|---|---|---|---|---|---|---|
| BookStackApp_BookStack | php | laravel | 350 | 0 | 0 | 0 / 0 / 0 | 0.4 / 2.2 / 0.5 | -2.6 / -2.5 / -2.7 | 5.685 | 3 | yes |

## Classes


## UNEXPECTED

none

## Failures

none

## Max Δ per language

- NODE: time (0.4, 'BookStackApp_BookStack'), memory (-2.6, 'BookStackApp_BookStack')
- SPRING: time (2.2, 'BookStackApp_BookStack'), memory (-2.5, 'BookStackApp_BookStack')
- PHP: time (0.5, 'BookStackApp_BookStack'), memory (-2.7, 'BookStackApp_BookStack')

## Pass: 1/1

