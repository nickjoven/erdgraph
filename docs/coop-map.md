# Co-op map: where Elden Ring enforces session rules

First mapping pass, 2026-10-03, against Steam build 25080141
(erdgraph build `23b3e3c5dc367d2b`). Every name below is a **proposal** in the
label store, not a confirmed fact. Addresses only hold for this build; use
`port_labels` after a patch.

## Method

Two harvests named about 1,700 functions with no hand reverse engineering:

- **Lua bindings (confidence 0.7).** Static initialisers bind native handlers to
  Lua event names. Each one takes a `DLRF::*MethodInvoker` vtable, one name
  string, and two code addresses: the handler, then an `atexit` destructor. 638
  handlers map one-to-one onto names.
- **Qualified-name strings (confidence 0.55).** FromSoft's debug macros embed the
  enclosing function's name, such as `CS::FieldArea::IsEnableFastTravel`. A
  string referenced by exactly one function names that function. Registration
  tables that list several names are excluded.

Hand-checked labels from `global_info`, `class_info` and disassembly fill gaps
the harvests cannot reach.

## Seamless Co-op constraints and their code

### Session ends when the host or a guest dies

| Lua name | Handler |
|---|---|
| `HostDead` | `0x140599f80` |
| `HostDead_1` | `0x14059a1a0` |
| `OnGuestDead` | `0x14059d950` |
| `OnGameLeave` | `0x14059d910` |
| `OnIrregularLeaveSession` | `0x14059da50` |

### Guests are kicked for leaving the host's area

| Name | Address | Evidence |
|---|---|---|
| `lua::StartClientLeaveAroundHost` | `0x1405a05f0` | Lua binding |
| `lua::NotifyClientLeaveAroundHost` | `0x14059b050` | Lua binding |
| `lua::NotifyClientLeavingAroundHost` | `0x14059b230` | Lua binding |
| `lua::NotifyWarningClientLeaveAroundHost` | `0x14059b380` | Lua binding |
| `lua::ReportHostLeaveArea` | `0x14059ede0` | Lua binding |
| `lua::OnLeave_Limit` | `0x14059e140` | Lua binding |
| `CSLuaEventConditionClientLeaveAroundHost` vf3 | `0x1405aedb0` | Only own slot that references the `StartClientLeaveAroundHost` name |
| `CS::CSStayInMultiplayAreaWarpStep::ctor` | `0x140cb7ef0` | Only taker of the step's vftable, inside the session manager's code range |

`CSStayInMultiplayAreaWarpStep` is a state machine with these steps:
StandBy, WaitFadeOut, WaitWarp, WaitAnim, WaitFadeIn, WaitCoolTime. Its name
suggests it pulls a phantom back into the permitted area, which is the behaviour
Seamless removes. This is the first candidate for a runtime trace.

### Boss arenas and invaders

| Lua name | Handler |
|---|---|
| `DeportBlackGhost_InBossArea` | `0x140598eb0` |
| `Failed_BossAreaMission_LeaveMap` | `0x140599460` |
| `BlockClear_LeaveAction1` | `0x1405989c0` |
| `BlockClear_LeaveAction2` | `0x1405989e0` |
| `BlockClear2_3Leave` | `0x140598740` |

The `BlockClear` handlers are the likeliest place where a boss kill ends the
session.

### Joining

The `OnBeJoinStart_*` family has 24 variants, including White, Black,
ForceJoin, and `ForceJoinDmyMultiForceJoin_SessionHost` and `_SessionGuest`.
They are all bound, and all are referenced together by
`lua_dispatch_BeJoinStart` at `0x14058db60`. Session jobs come from RTTI:
`JoinSessionJob`, `BreakInJoinSessionJob`, `SessionCreateJob`, and
`SessionLeaveJob`, whose constructor is at `0x140a23b70`.

### Torrent and fast travel

| Name | Address | Evidence |
|---|---|---|
| `lua::IsHorseCall` | `0x140300cf0` | Lua binding |
| `CS::FieldArea::IsEnableFastTravel` | `0x140621920` | Qualified-name string; a boolean predicate over an event-flag lookup |
| `CS::PlayRegionParam::CanStartMultiplay` | `0x140d45930` | Qualified-name string; same predicate shape |
| `CS::PlayRegionParam::CanStartBreakInAsHost` | `0x140d457e0` | Qualified-name string |
| `CSFastTravelOverrideRegionMan` and `CSDisableHorseOverrideRegionMan` | RTTI singletons | Region-based overrides, registered at `0x1400a1a10` and `0x1400a19b0` |

### Session manager and transport

`g_CSSessionManager` is proposed at `0x143d7e540`. It is read by 503 functions,
and its writers take `CSSessionManagerImp` vtables. Transport classes are
`DLNR3D::SessionManagerSteam`, `SessionSteam` and `SessionMemberSteam`, on top
of the Steam API imports.

## Shared predicate pattern

`IsEnableFastTravel`, `CanStartMultiplay`, `SosSignMan::OnLeavePlayer` and
`CSSessionManagerImp::_ShowJoinCheckGuestLeaveReasonMessage` all query the
global `0x143d6c4b8` through `0x1405d2180`, passing their own name for
debugging. That pair is probably the event-flag or region-parameter lookup that
gates multiplayer behaviour. Identifying it would expose many gates at once, so
it is the top static target.

## Next steps

1. **Review pass.** A second agent confirms or refutes the hand labels and samples
   the harvests. Nothing above is confirmed yet.
2. **Name `0x1405d2180` and `0x143d6c4b8`.** Start with `class_info` on the
   event-flag manager classes and `global_info` on readers.
3. **Runtime harness, Windows side.** Hook `HostDead`, `StartClientLeaveAroundHost`,
   `OnLeave_Limit` and the `CSStayInMultiplayAreaWarpStep` constructor with
   logging only, under me3 or Mod Engine 2 offline, and record two-client traces.
4. **Port globals.** Globals have no signature yet. Anchor them through a
   referencing instruction so they survive patches.
