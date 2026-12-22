# Log Search: entry detail viewer

## Intent
A non-engineer can click any Log Search result and understand what happened,
then step through the neighbouring entries without going back to the table.

## Goals
- Click (or Enter on) a result row to open a pop-up over the list.
- Previous / Next walk the filtered result list, across page boundaries.
  Left/Right arrows do the same; Esc or the close button returns to the list,
  on the page holding the last entry viewed.
- Plain English first; every raw field still available.

## Non-goals
- No new FortiAnalyzer calls or server routes: the rows are already in the browser.
- No separate browser window, no printing or sharing of a single entry.

## Anti-goals
- Guessing. A missing value is left out; an unrecognised action is shown as
  itself, never labelled allowed or blocked.

## Approaches
1. Pop-up over the list (chosen): room to read, closing returns to the same place.
2. Side panel: list stays visible, but both get cramped with many columns.
3. Separate browser window: movable to a second monitor, but pop-up blockers
   interfere and it drifts from the list after a new search.

## Design
Header: "Log entry N of M", Previous, Next, close. Tabs:

| Tab | Content |
|---|---|
| Summary | Verdict badge, one plain sentence, short From / To / Application / Why / Data list |
| Who & where | Source and destination side by side: name, address, country, device, interface |
| Traffic | Duration, bytes, packets, protocol, address translation, session |
| Rule | Firewall, rule number and name; rule 0 explained as "no rule allowed it" |
| All fields | Every raw field with a plain label beside the technical name |

The summary sentence depends on the log type (traffic, web filter, attack,
virus, application control, event, other). Verdicts use the same action
groups as the Connection Timeline. The chosen tab is kept while stepping.

## Left to the builder
Wording, field-label dictionary, styling (existing modal styles and theme colours).
