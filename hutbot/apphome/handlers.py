"""The Slack side of the config UI: publish, open, read back, apply.

The only half of `apphome` that talks to Slack or changes anything, and every change goes
through `webui_backend` — the same validation and write path the web UI saves through, so the
two cannot drift into disagreeing about what a valid rule is.

Two rules hold the design together:

* **Every submit sends a whole config document.** `validate_config_payload` falls back to
  `DEFAULT_CONFIG` for any key a payload leaves out, so a partial save would silently reset
  every field the form did not show. A section's submit therefore starts from
  `ui_snapshot_configs`, overlays the fields that section owns, and hands the whole thing over.
  That also carries `disabled_reason` through, which is what lets the hub's Enable toggle
  count as an explicit re-enable while an unrelated save leaves an automatic disable standing.

* **No drafts anywhere.** A row form's submit *is* the write, and a list is re-read from the
  live config every time it is rendered. Nothing to persist across a restart, nothing to
  expire, and no way for the screen to disagree with `bot.json`.

And one rule about the modal itself: **a view that was pushed is left by popping it, never by
replacing it.** Slack caps a modal stack at three, and `response_action: "update"` replaces
the current view rather than popping it — so answering a pushed form's save with the view to
land on leaves a second copy of that view on the stack, and the third edit in one sitting gets
`push_limit_reached`. A plain `ack()` pops instead, and the view underneath is then refreshed
in place with `previous_view_id`. Pushing is what buys Slack's own back affordance, which
beats a Back button in the body of every form.

The budget, which nothing may exceed:

* 1 — the rule hub, the only `views.open`.
* 2 — a section form, a row list, an export or an import, all pushed from the hub.
* 3 — a row form, a row's delete confirmation or the escalation form, pushed from a list.

Nothing goes deeper, because the variable reference is not a view of its own: Block Kit has no
collapsible section, so the reference is folded into the form that asked for it, and the fold
is a redraw of that same view. A redraw costs no depth, which is what lets it work from a row
form already sitting at the bottom of the budget. Every form is pushed, so no view carries a
Back button of its own; Slack draws one for each of them.
"""

import asyncio
import time

from slack_bolt.async_app import AsyncApp
from slack_sdk.errors import SlackApiError

from logutil import log, log_error, log_warning

from . import fields
from . import views
from .. import access
from .. import configexport
from .. import opsgenie
from .. import slackcache
from .. import state
from .. import webui_backend
from ..constants import CONFIG_UI_ACTION_PREFIX
from ..models import OpsGenieTokens
from ..textutil import channel_label


def describe_home_opened(event: dict) -> str:
    """Where an `app_home_opened` came from, as a log-line origin (see `logutil.log_origin`)."""
    user_id = (event or {}).get('user', '') or 'unknown viewer'
    return f"App Home {(event or {}).get('tab', '') or 'tab'} opened by {user_id}"


def _describe_where(body: dict, action: dict | None = None) -> str:
    """`rule 'nightly' in C0123`, from whatever the interaction carries.

    The channel is named by id, not by name: resolving it would be a Slack call at the very
    frame whose failures this origin exists to explain, and no view needs the name anyway —
    Slack renders `<#C0123>` itself.
    """
    target = _target(body, action or {})
    where = channel_label(target.get('channel_id', ''))
    config_name = target.get('config_name', '')
    return f"rule '{config_name}' in {where}" if config_name else where


def describe_action(body: dict, action: dict) -> str:
    """Where a config UI interaction came from, as a log-line origin."""
    user_id = (body.get('user', {}) or {}).get('id', '') or 'unknown user'
    action_id = action.get('action_id', '') or '?'
    return f"config UI {action_id} on {_describe_where(body, action)} from {user_id}"


def describe_submission(body: dict) -> str:
    """Where a config UI form submission came from, as a log-line origin."""
    user_id = (body.get('user', {}) or {}).get('id', '') or 'unknown user'
    callback_id = (body.get('view', {}) or {}).get('callback_id', '') or '?'
    return f"config UI save {callback_id} on {_describe_where(body)} from {user_id}"


def describe_options(body: dict) -> str:
    """Where a config UI typeahead lookup came from, as a log-line origin."""
    user_id = (body.get('user', {}) or {}).get('id', '') or 'unknown user'
    action_id = body.get('action_id', '') or '?'
    return f"config UI options {action_id} on {_describe_where(body)} from {user_id}"


def _parts(action_id: str) -> list[str]:
    """`hutbot_cfg:row:conditions:menu:2` → `["row", "conditions", "menu", "2"]`."""
    prefix = f"{CONFIG_UI_ACTION_PREFIX}:"
    return action_id[len(prefix):].split(':') if action_id.startswith(prefix) else []


def _selected(action: dict):
    """What the pressed element carries: an option's value, or the button's own."""
    if 'selected_option' in action:
        chosen = action['selected_option']
        return chosen.get('value') if isinstance(chosen, dict) else None
    return action.get('value')


def _target(body: dict, action: dict) -> dict:
    """Which channel and rule an interaction is about.

    A button says so in its own `value`, because a Home-tab press has no view to fall back on
    that names the rule. Everything else takes it from the view's `private_metadata`.
    """
    from_view = fields.decode_meta((body.get('view') or {}).get('private_metadata') or "")
    if action.get('value'):
        from_button = fields.decode_meta(action['value'])
        if from_button.get('channel_id'):
            return from_button
    return from_view


def _input_ids(view: dict) -> dict:
    """Map logical fields to the input blocks in the currently displayed iteration."""
    return {fields.block_id(fields.field_of(block['block_id'])): block['block_id']
            for block in view.get('blocks') or []
            if block.get('type') == 'input' and fields.field_of(block.get('block_id', ''))}


def _values(view: dict, action: dict | None = None) -> dict:
    raw = (view.get('state') or {}).get('values') or {}
    if 'blocks' not in view:
        revision = fields.decode_meta(view.get('private_metadata', ''))['revision']
        suffix = f":r{revision}"
        if any(key.endswith(suffix) for key in raw):
            return {key.removesuffix(suffix): entry for key, entry in raw.items()
                    if key.endswith(suffix)}
        return raw
    values = {}
    for block in view['blocks']:
        field = fields.field_of(block.get('block_id', ''))
        if block.get('type') != 'input' or not field:
            continue
        physical = block['block_id']
        action_id = block['element']['action_id']
        payload = raw.get(physical, {}).get(action_id)
        if action and action.get('block_id') == physical and action.get('action_id') == action_id:
            payload = action
        if payload is not None:
            values[fields.block_id(field)] = {action_id: payload}
    return values


def _modal_view_id(body: dict) -> str:
    """The id of the open *modal* this interaction came from, or `""` for anything else.

    The Home tab is a view too, and its `block_actions` carry it — so testing merely for a
    view id would treat a press on the tab as a press inside a modal and `views.update` the
    tab itself. Slack accepts that: it renders the modal's blocks in the tab and silently
    drops the submit and close buttons, which a home view has no chrome for. The result is a
    form with no way to save it.
    """
    view = body.get('view') or {}
    return (view.get('id') or "") if view.get('type') == 'modal' else ""


def _meta(config_names=()) -> dict:
    """`ui_meta`, plus the rule names only this channel knows about.

    The rule names let a `config` button and a `config` escalation be picked from a list
    rather than typed as a comma-separated string.
    """
    meta = webui_backend.ui_meta()
    meta['config_names'] = sorted(config_names)
    return meta


def _configs(channel_id: str) -> dict:
    """A channel's rules, redacted, without creating an entry for a channel that has none.

    Deliberately not `slackcache.get_channel_by_id`: that inserts an empty entry for any
    channel it is asked about, and `save_configuration` writes the whole tree — so browsing
    the Home tab would grow `bot.json` a key at a time.
    """
    return webui_backend.ui_snapshot_configs(channel_id)


async def _edit_refusal(app: AsyncApp, channel_id: str, user_id: str) -> str:
    """Why this user may not edit this channel's rules, or "" when they may.

    The same people who may run commands (`access.command_refusal`: full members of this
    workspace, no guests, no Slack Connect members), and only in a channel they are in.
    Re-checked on every interaction rather than once: a modal outlives the membership it was
    opened with, and so does the ephemeral `show config` the Edit button sits on.
    """
    if not channel_id or not user_id:
        return "no channel or user to check"
    refusal = await access.command_refusal(app, user_id)
    if refusal:
        return refusal
    if not await slackcache.is_user_in_channel(app, channel_id, user_id):
        return "the user is not a member of the channel"
    return ""


# --- the Home tab ---------------------------------------------------------------------

async def refresh_home(app: AsyncApp, user_id: str, channel_id: str = "") -> None:
    """Publish this user's Home tab, for `channel_id` or for wherever they last were."""
    if not user_id:
        return
    refusal = await access.command_refusal(app, user_id)
    if refusal:
        # Not even the list of rules: it names channels, people and calendars, which is what
        # `access` keeps from guests and from other organizations.
        log_warning(f"Config UI: refused the Home tab: {refusal}.")
        await _publish_home(app, user_id, views.refused_home_view(_meta(), refusal))
        return
    user = await slackcache.get_user_by_id(app, user_id)
    channels = await webui_backend.list_user_config_channels(app, user) if user else []
    known = {channel['id'] for channel in channels}
    chosen = channel_id or state.home_tab_channel.get(user_id) or ""
    if chosen not in known:
        chosen = channels[0]['id'] if channels else ""
    # Recorded even when empty: the key is also how a later mutation knows this process has
    # published a tab for this user and that refreshing it is worth a call.
    state.home_tab_channel[user_id] = chosen
    await _publish_home(app, user_id, views.home_view(_meta(), chosen, channels, _configs(chosen)))


async def _publish_home(app: AsyncApp, user_id: str, view: dict) -> None:
    try:
        await app.client.views_publish(user_id=user_id, view=view)
    except SlackApiError as e:
        error = (e.response or {}).get('error', '')
        if error == 'app_home_disabled':
            # Not retried and not raised: the fix is one switch in the Slack app, and the
            # modal editor from `show config` works without it.
            log_warning("App Home is not enabled for this Slack app, so the configuration "
                        "tab cannot be published. Enable App Home → Home Tab.")
        else:
            log_error("Could not publish the App Home tab:", e)


async def _refresh_home_if_open(app: AsyncApp, user_id: str) -> None:
    """Republish only for a user this process has already published a tab for."""
    if user_id in state.home_tab_channel:
        await refresh_home(app, user_id)


async def handle_app_home_opened(app: AsyncApp, event: dict) -> None:
    """The `app_home_opened` event — the same event fires for the Messages tab."""
    if (event or {}).get('tab') != 'home':
        return
    user_id = event.get('user') or ""
    # The published view survives a restart, so its metadata remembers the channel when this
    # process's own memory does not.
    remembered = fields.decode_meta((event.get('view') or {}).get('private_metadata') or "")
    await refresh_home(app, user_id, state.home_tab_channel.get(user_id)
                       or remembered.get('channel_id', ""))


# --- opening and navigating views -----------------------------------------------------

# A `trigger_id` expires three seconds after the click. Checking who clicked usually takes a
# fraction of that, but a cold cache or a retried lookup can take longer; then a "Loading…" view
# takes the trigger in time, and the view the click asked for replaces it once it is known.
_TRIGGER_DEADLINE_SECONDS = 2.0
# Where `_hold_trigger` keeps the id of that view on the interaction's body.
_HELD_VIEW = '_hutbot_held_view_id'
# Where `handle_action` keeps a redraw's arrival number on the interaction's body.
_REDRAW_SEQ = '_hutbot_redraw_seq'


def _uses_trigger(kind: str, parts: list[str], action: dict, body: dict) -> str:
    """"open" or "push" when this interaction opens a view with its trigger, else ""."""
    if kind == 'pick_rule' or (kind in ('rule', 'new_rule') and not _modal_view_id(body)):
        return "open"
    if kind in ('rename', 'open', 'export', 'import'):
        return "push"
    if kind == 'field':
        # The condition mode applies at once and may be refused, which a pushed notice says.
        return "push"
    if kind == 'row':
        verb = parts[2] if len(parts) > 2 else ""
        if verb == 'add' or verb == 'menu':
            return "push"
    return ""


async def _hold_trigger(app: AsyncApp, body: dict, how: str) -> None:
    """Spend the trigger on a "Loading…" view before it expires; see `_TRIGGER_DEADLINE_SECONDS`."""
    loading = views.notice_view("Loading…", "Checking that you may edit this channel's rules…")
    try:
        opener = app.client.views_open if how == "open" else app.client.views_push
        response = await opener(trigger_id=body.get('trigger_id'), view=loading)
    except SlackApiError as e:
        log_error("Could not open a configuration modal:", e)
        return
    view_id = ((response or {}).get('view') or {}).get('id') or ""
    if view_id:
        body[_HELD_VIEW] = view_id


async def _replace_held(app: AsyncApp, body: dict, view: dict) -> bool:
    """Put `view` where `_hold_trigger` opened its placeholder; False when there is none."""
    held = body.get(_HELD_VIEW)
    if not held:
        return False
    try:
        await app.client.views_update(view_id=held, view=view)
    except SlackApiError as e:
        log_error("Could not update a configuration modal:", e)
    return True


async def _open(app: AsyncApp, body: dict, view: dict) -> None:
    if await _replace_held(app, body, view):
        return
    try:
        await app.client.views_open(trigger_id=body.get('trigger_id'), view=view)
    except SlackApiError as e:
        log_error("Could not open a configuration modal:", e)


async def _update(app: AsyncApp, body: dict, view: dict, guarded: bool = False) -> None:
    """Move the one open modal to another view. The only navigation there is.

    Navigation sends no `hash`: one user drives one modal, so a hash would only buy
    `hash_conflict` failures. A redraw is `guarded`: two quick changes to a select can finish
    out of order, and the hash of the view the interaction came from is what keeps the older
    redraw from replacing the newer one — Slack refuses it, and the newer form stays.
    """
    view_id = _modal_view_id(body)
    if not view_id:
        # Never the Home tab: see `_modal_view_id`. Reaching here means a caller that should
        # have opened a modal updated one instead, which would strip the form's buttons.
        log_error("Config UI: asked to update a modal from an interaction that has none.")
        return
    view_hash = ((body.get('view') or {}).get('hash') or "") if guarded else ""
    try:
        if view_hash:
            await app.client.views_update(view_id=view_id, view=view, hash=view_hash)
        else:
            await app.client.views_update(view_id=view_id, view=view)
    except SlackApiError as e:
        if view_hash and (e.response or {}).get('error') == 'hash_conflict':
            if state._apphome_latest_redraw.get(view_id) == body.get(_REDRAW_SEQ):
                # This is the newest interaction with the view, and an older redraw that
                # started from the same view landed first: this one still has to show.
                await _update(app, body, view)
            # Otherwise a newer redraw got there first, and it is the one to keep.
            return
        log_error("Could not update a configuration modal:", e)


async def _push(app: AsyncApp, body: dict, view: dict) -> None:
    """Open a view on top of the current one, so Slack draws its own way back to it.

    Safe only because every pushed view is popped and never replaced — see the depth budget in
    this module's docstring. It also means the view underneath keeps whatever was typed into
    it, which is what lets the variable reference be read without losing a half-written
    message.
    """
    if await _replace_held(app, body, view):
        return
    try:
        await app.client.views_push(trigger_id=body.get('trigger_id'), view=view)
    except SlackApiError as e:
        log_error("Could not open a configuration modal:", e)


async def _pop_to(app: AsyncApp, ack, view: dict, landing: dict) -> None:
    """Close the pushed view that was just submitted, and refresh the one underneath.

    The plain `ack()` is the pop. `response_action: "update"` would put `landing` *in the
    submitted view's place* instead, leaving the stack one deeper after every save until
    Slack refuses the next push.
    """
    parent_id = (view or {}).get('previous_view_id') or ""
    if not parent_id:
        # Nothing underneath, so there is nothing to pop back to: this view is the modal.
        await ack(response_action="update", view=landing)
        return
    await ack()
    await _refresh_saved_view(app, parent_id, landing)
    root_id = view.get('root_view_id')
    if root_id and root_id != parent_id and landing.get('callback_id', '').endswith(':' + views.VIEW_LIST):
        target = fields.decode_meta(landing['private_metadata'])
        await _refresh_saved_view(app, root_id, _hub(target['channel_id'], target['config_name']))


async def _refresh_saved_view(app: AsyncApp, view_id: str, view: dict) -> None:
    try:
        await app.client.views_update(view_id=view_id, view=view)
    except SlackApiError as e:
        # Slack pops immediately on ack. The user can close this view before its refresh
        # arrives, while another view underneath still needs the saved summary.
        if (e.response or {}).get('error') != 'not_found':
            log_error("Could not refresh the view under a saved form:", e)


def _hub(channel_id: str, config_name: str, configs: dict | None = None) -> dict:
    """The rule hub, always built from the live config rather than from what was on screen."""
    configs = configs if configs is not None else _configs(channel_id)
    config = configs.get(config_name)
    if config is None:
        return views.notice_view("Gone", f"`{config_name}` no longer exists in <#{channel_id}>.")
    return views.hub_view(_meta(configs), channel_id, config_name, config)


def _section_landing(channel_id: str, config_name: str, section: str) -> dict:
    """Where a saved section pops back to.

    The button list for an escalation, which is reached from there because the two
    cross-check each other; the rule hub for every other section.
    """
    if section == "escalation":
        return _list_view(channel_id, config_name, "buttons")
    return _hub(channel_id, config_name)


def _list_view(channel_id: str, config_name: str, section: str) -> dict:
    configs = _configs(channel_id)
    config = configs.get(config_name)
    if config is None:
        return views.notice_view("Gone", f"`{config_name}` no longer exists in <#{channel_id}>.")
    builder = views.conditions_view if section == "conditions" else views.buttons_view
    return builder(_meta(configs), channel_id, config_name, config)


def _section_view(channel_id: str, config_name: str, section: str,
                  config: dict | None = None) -> dict:
    configs = _configs(channel_id)
    config = config if config is not None else configs.get(config_name)
    if config is None:
        return views.notice_view("Gone", f"`{config_name}` no longer exists in <#{channel_id}>.")
    return views.section_view(_meta(configs), channel_id, config_name, section, config)


# --- writing ---------------------------------------------------------------------------

async def _apply(app: AsyncApp, channel_id: str, config_name: str,
                 changes: dict, user_id: str) -> tuple[bool, dict]:
    """Overlay `changes` onto the stored rule and save the whole document.

    The snapshot is taken here, at apply time rather than when the form opened, so a
    concurrent edit to a field this form does not touch survives. The redacted `calendar_url`
    it carries is what `validate_config_payload` reads as "unchanged", which is why an
    unrelated section's save cannot disturb a stored feed URL. `user_id` is who saves it, for
    the checks that depend on the author (a `post_channel` target must be a channel they are in).
    """
    async with _write_lock(channel_id):
        snapshot = _configs(channel_id).get(config_name)
        if snapshot is None:
            return False, {'name': "That rule no longer exists."}
        stored = webui_backend.ui_stored_config(channel_id, config_name)
        snapshot.update(changes)
        # `expected`: a slash command or the web UI may change the rule while this one is being
        # validated, and writing the whole snapshot back would undo that change.
        return await webui_backend.ui_apply_config(app, channel_id, config_name, snapshot, user_id,
                                                   expected=stored)


def _write_lock(channel_id: str) -> asyncio.Lock:
    """Serializes this UI's read-overlay-write saves per channel (see `state`)."""
    return state._apphome_write_locks.setdefault(channel_id, asyncio.Lock())


async def _apply_rows(app: AsyncApp, channel_id: str, config_name: str, kind: str,
                      index: int, row: dict | None, user_id: str,
                      fingerprint: str = "") -> tuple[bool, dict]:
    """Write one row of `conditions` or `buttons`; `row=None` deletes it.

    Indexes line up with the backend's error keys because validation reports per input row —
    it steps over a bad row rather than compacting the list. `fingerprint` is the row the form
    or menu was drawn for (`fields.row_fingerprint`); when the index now holds another row,
    because someone else changed the list meanwhile, nothing is written.
    """
    async with _write_lock(channel_id):
        return await _apply_rows_locked(app, channel_id, config_name, kind, index, row, user_id,
                                        fingerprint)


async def _apply_rows_locked(app: AsyncApp, channel_id: str, config_name: str, kind: str,
                             index: int, row: dict | None, user_id: str,
                             fingerprint: str) -> tuple[bool, dict]:
    snapshot = _configs(channel_id).get(config_name)
    if snapshot is None:
        return False, {'name': "That rule no longer exists."}
    stored = webui_backend.ui_stored_config(channel_id, config_name)
    rows = list(snapshot.get(kind) or [])
    if fingerprint == fields.NEW_ROW and row is not None:
        # Appended where the list ends now: someone else's row added meanwhile stays.
        appended_at = len(rows)
        rows.append(row)
        snapshot[kind] = rows
        ok, errors = await webui_backend.ui_apply_config(app, channel_id, config_name, snapshot,
                                                         user_id, expected=stored)
        # The form addresses its errors by the index it was opened with.
        moved = f"{kind}.{appended_at}"
        return ok, {(f"{kind}.{index}" + key[len(moved):]
                     if key == moved or key.startswith(moved + ".") else key): message
                    for key, message in (errors or {}).items()}
    if fingerprint and not (0 <= index < len(rows)
                            and fields.row_fingerprint(rows[index]) == fingerprint):
        return False, {'name': "That row was changed by someone else since this was opened. "
                               "Go back and open it again."}
    if row is None:
        if not 0 <= index < len(rows):
            return False, {'name': "That row is already gone."}
        rows.pop(index)
    elif index >= len(rows):
        rows.append(row)
    else:
        rows[index] = row
    snapshot[kind] = rows
    return await webui_backend.ui_apply_config(app, channel_id, config_name, snapshot, user_id,
                                               expected=stored)


# --- block_actions ---------------------------------------------------------------------

async def handle_action(app: AsyncApp, body: dict, action: dict,
                        opsgenie_tokens: OpsGenieTokens = OpsGenieTokens()) -> None:
    """One `hutbot_cfg:` interaction. Already acked by the caller."""
    parts = _parts(action.get('action_id') or "")
    if not parts:
        return
    target = _target(body, action)
    channel_id, config_name = target.get('channel_id', ""), target.get('config_name', "")
    user_id = (body.get('user') or {}).get('id') or ""
    kind = parts[0]
    if kind in ('render', 'variables') and _modal_view_id(body):
        # Numbered on arrival, before anything is awaited, so a redraw can tell whether it is
        # the newest one for its view (see `_update`).
        # Past the revision the view already carries, too: after a restart the counter starts
        # over while an open form still has inputs numbered by the process before.
        shown = fields.decode_meta((body.get('view') or {}).get('private_metadata') or "")
        state._apphome_redraw_counter = max(state._apphome_redraw_counter,
                                            shown.get('revision', 0)) + 1
        body[_REDRAW_SEQ] = state._apphome_redraw_counter
        state._apphome_latest_redraw[_modal_view_id(body)] = body[_REDRAW_SEQ]

    if kind == 'channel' or (kind == 'options' and parts[1:2] == ['channels']):
        # The picker's own value is the channel, not the view's metadata — from the static
        # select, or from the searched one a user with many channels gets.
        await refresh_home(app, user_id, str(_selected(action) or ""))
        return
    if kind == 'refresh':
        await refresh_home(app, user_id, channel_id)
        return

    checking = asyncio.ensure_future(_edit_refusal(app, channel_id, user_id))
    await asyncio.wait({checking}, timeout=_TRIGGER_DEADLINE_SECONDS)
    how = _uses_trigger(kind, parts, action, body)
    if not checking.done() and how:
        await _hold_trigger(app, body, how)
    refusal = await checking
    if refusal:
        # The action, the channel and the user are all in the line's origin already.
        log_warning(f"Config UI: refused, {refusal}.")
        await _replace_held(app, body, views.notice_view(
            "Not allowed", f"You cannot edit this channel's rules: {refusal}."))
        return

    if kind == 'pick_rule':
        configs = _configs(channel_id)
        await _open(app, body, views.picker_view(_meta(configs), channel_id, configs))
    elif kind == 'rule':
        # From the Home tab there is no modal yet; from the picker there is one to replace.
        await _open_or_update(app, body, _hub(channel_id, config_name))
    elif kind == 'new_rule':
        await _open_or_update(app, body, views.name_view(_meta(), channel_id))
    elif kind == 'rename':
        await _push(app, body, views.name_view(_meta(), channel_id, config_name))
    elif kind == 'open':
        section = parts[1] if len(parts) > 1 else ""
        view = (_list_view(channel_id, config_name, section)
                if section in fields.LIST_SECTIONS
                else _section_view(channel_id, config_name, section))
        await _push(app, body, view)
    elif kind == 'toggle_enabled':
        await _toggle_enabled(app, body, channel_id, config_name, user_id)
    elif kind == 'delete':
        await _delete_rule(app, body, channel_id, config_name, user_id)
    elif kind == 'run':
        await _run_now(app, channel_id, config_name, user_id, opsgenie_tokens)
    elif kind == 'export':
        configs = _configs(channel_id)
        config = configs.get(config_name)
        await _push(app, body, views.export_view(_meta(configs), channel_id, config_name,
                                                 config) if config is not None
                    else views.notice_view("Gone", f"`{config_name}` no longer exists."))
    elif kind == 'import':
        await _push(app, body, views.import_view(_meta(_configs(channel_id)), channel_id,
                                                 config_name))
    elif kind == 'row':
        await _row_action(app, body, target, parts, action, user_id)
    elif kind == 'field':
        # The only immediately-applied field outside a form: the condition mode, which sits in
        # a list view that has no submit button to wait for.
        if len(parts) > 1 and parts[1] == 'conditions_mode':
            ok, errors = await _apply(app, channel_id, config_name,
                                      {'conditions_mode': str(_selected(action) or "")}, user_id)
            if not ok:
                # Saved as a whole rule, so a problem elsewhere in it can refuse this change;
                # the list would otherwise just snap back without a word.
                await _push(app, body, views.notice_view(
                    "Not changed", "\n".join(f"• {message}" for message in errors.values())))
                return
            await _update(app, body, _list_view(channel_id, config_name, "conditions"))
            # A slow check may have put a "Loading…" view on top for the notice above.
            await _replace_held(app, body, views.notice_view(
                "Changed", "The condition mode is saved. Use Back to return to the list."))
            await _refresh_home_if_open(app, user_id)
    elif kind == 'variables':
        # The fold is a redraw of this same view with the reference in or out of it, so
        # everything typed into the form survives being read.
        await _redraw(app, body, target, expanded=not target.get('variables_expanded'))
    elif kind == 'render':
        await _redraw(app, body, target, action=action)


async def _open_or_update(app: AsyncApp, body: dict, view: dict) -> None:
    """Open the modal, or move the already-open one — for the two entry points that are both.

    `rule` and `new_rule` are reachable from the Home tab, where there is no modal yet, and
    from inside one, where there is.
    """
    await (_update(app, body, view) if _modal_view_id(body) else _open(app, body, view))


async def _toggle_enabled(app: AsyncApp, body: dict, channel_id: str, config_name: str,
                          user_id: str) -> None:
    configs = _configs(channel_id)
    config = configs.get(config_name)
    if config is None:
        await _update(app, body, _hub(channel_id, config_name, configs))
        return
    # `disabled_reason` rides along in the snapshot, which is what makes turning a rule the
    # bot disabled itself back on count as an explicit re-enable rather than a stale save.
    ok, errors = await _apply(app, channel_id, config_name,
                              {'enabled': not config.get('enabled', True)}, user_id)
    if not ok:
        log_warning(f"Config UI: could not toggle the rule: {errors}")
    await _update(app, body, _hub(channel_id, config_name))
    await _refresh_home_if_open(app, user_id)


async def _delete_rule(app: AsyncApp, body: dict, channel_id: str, config_name: str,
                       user_id: str) -> None:
    ok, message = await webui_backend.ui_delete_config(app, channel_id, config_name)
    if not ok:
        await _update(app, body, views.notice_view("Not deleted", message))
        return
    configs = _configs(channel_id)
    await _update(app, body, views.picker_view(_meta(configs), channel_id, configs))
    await _refresh_home_if_open(app, user_id)


async def _run_now(app: AsyncApp, channel_id: str, config_name: str, user_id: str,
                   opsgenie_tokens: OpsGenieTokens) -> None:
    """Run a rule from the hub, through the same handler `run config` uses.

    Imported here rather than at module scope: `commands.setters` reaches back into
    `webui_backend`, and a top-level import would tie this module into that cycle for a
    feature one button uses.
    """
    from ..commands import setters
    channel = await slackcache.get_channel_by_id(app, channel_id)
    user = await slackcache.get_user_by_id(app, user_id)
    if channel is None or user is None:
        return
    await setters.run_config_now(app, opsgenie_tokens, channel, config_name, user)


async def _row_action(app: AsyncApp, body: dict, target: dict, parts: list[str], action: dict,
                      user_id: str) -> None:
    """Add, edit or delete one condition or button row."""
    channel_id, config_name = target.get('channel_id', ""), target.get('config_name', "")
    kind = parts[1] if len(parts) > 1 else ""
    verb = parts[2] if len(parts) > 2 else ""
    if kind not in fields.LIST_SECTIONS:
        return
    row_view = (views.condition_row_view if kind == "conditions" else views.button_row_view)
    configs = _configs(channel_id)
    config = configs.get(config_name)
    if config is None:
        await _update(app, body, views.notice_view(
            "Gone", f"`{config_name}` no longer exists in <#{channel_id}>."))
        return
    rows = config.get(kind) or []

    if verb == 'add':
        # A new row is the one past the end; `_apply_rows` appends rather than replaces.
        await _push(app, body, row_view(_meta(configs), channel_id, config_name, len(rows), {},
                                        fingerprint=fields.NEW_ROW))
        return
    if verb != 'menu':
        return
    choice = str(_selected(action) or "")
    operation, _, rest = choice.partition(':')
    raw_index, _, fingerprint = rest.partition(':')
    if not raw_index.isdigit():
        return
    index = int(raw_index)
    if operation == 'edit':
        row = rows[index] if index < len(rows) else {}
        if fingerprint and fields.row_fingerprint(row) != fingerprint:
            await _update(app, body, _list_view(channel_id, config_name, kind))
            await _replace_held(app, body, views.notice_view(
                "Changed meanwhile", "That row was changed by someone else; the list is "
                                     "refreshed. Use Back and open it again."))
            return
        await _push(app, body, row_view(_meta(configs), channel_id, config_name, index, row,
                                        fingerprint=fingerprint))
        return
    if operation == 'delete':
        if index >= len(rows) or (fingerprint and fields.row_fingerprint(rows[index]) != fingerprint):
            await _push(app, body, views.notice_view(
                "Not deleted", "That row is gone or was changed meanwhile; nothing was deleted."))
            return
        await _push(app, body, views.delete_row_view(
            channel_id, config_name, kind, index, rows[index],
            fingerprint or fields.row_fingerprint(rows[index])))
        return


async def _submit_delete_row(app: AsyncApp, ack, view: dict, target: dict, user_id: str) -> None:
    """The confirmation of a row delete was accepted: delete it, and pop back onto its list."""
    channel_id, config_name = target['channel_id'], target['config_name']
    kind = target.get('section', "")
    index = target.get('row')
    if kind not in fields.LIST_SECTIONS or index is None:
        await ack()
        return
    ok, errors = await _apply_rows(app, channel_id, config_name, kind, index, None, user_id,
                                   target.get('fingerprint', ""))
    if not ok:
        # A refusal here is a cross-check the deletion broke (a delay button losing its
        # escalation, say), so it has to say why instead of silently not deleting.
        await ack(response_action="update", view=views.notice_view(
            "Not deleted", "\n".join(f"• {message}" for message in errors.values())))
        return
    await _pop_to(app, ack, view, _list_view(channel_id, config_name, kind))


def _with_variable_inserted(values: dict, pending: dict) -> dict:
    """`pending`, with any variable just chosen appended to the field it belongs to.

    Appended rather than inserted at the cursor: Slack tells us where nothing is, only what
    the fields hold. Appending is the one placement that is never wrong about what the person
    meant to keep, and moving it afterwards is a keystroke.
    """
    for block, entry in (values or {}).items():
        field = fields.variable_pick_field(block)
        if not field or field not in pending:
            continue
        chosen = fields.read_block(values, block)
        if not chosen or chosen == fields.NO_OPTION_VALUE:
            continue
        current = str(pending.get(field) or "")
        separator = "" if not current or current.endswith((" ", "\n")) else " "
        inserted = f"{current}{separator}{{{{{chosen}}}}}"
        if len(inserted) > views.SLACK_TEXT_INPUT_LIMIT:
            # The form could not show the longer text and would leave the field out — losing
            # the draft. Nothing is inserted instead.
            continue
        pending[field] = inserted
    return pending


async def _redraw(app: AsyncApp, body: dict, target: dict,
                  expanded: bool | None = None, action: dict | None = None) -> None:
    """Rebuild a form from what is on screen.

    Three things ask for this: a value that decides which other fields the form shows, a
    variable being picked, and the reference being folded in or out. All three rebuild from
    the view's own state rather than from storage, so nothing typed is lost — and none of them
    saves anything: a redraw is not a write.

    `expanded` overrides the fold the view came with, which is how the toggle flips it.
    """
    channel_id, config_name = target.get('channel_id', ""), target.get('config_name', "")
    if expanded is None:
        expanded = bool(target.get('variables_expanded'))
    values = _values(body.get('view') or {}, action)
    configs = _configs(channel_id)
    config = configs.get(config_name)
    if config is None:
        return
    fields.remember_option_values(configs.keys())
    try:
        changed = _parts(action['action_id'])[1:2] if action else []
        view = _redrawn_view(configs, config, values, target, expanded, changed == ['escalation_kind'])
    except fields.UnresolvedOption:
        log_warning("Config UI: not redrawn, the form names a rule that is no longer there.")
        return
    if view is None:
        return
    # The arrival number, not the view's revision + 1: two redraws started from the same view
    # would otherwise give their inputs the same ids, and Slack would keep the older input.
    revision = body.get(_REDRAW_SEQ) or target.get('revision', 0) + 1
    await _update(app, body, views.revised(view, revision), guarded=True)


def _redrawn_view(configs: dict, config: dict, values: dict, target: dict,
                  expanded: bool, escalation_kind_changed: bool = False) -> dict | None:
    channel_id, config_name = target.get('channel_id', ""), target.get('config_name', "")
    section = target.get('section', "")
    fingerprint = target.get('fingerprint', "")
    if section in fields.LIST_SECTIONS:
        row = target.get('row')
        row = 0 if row is None else row
        # A stored text too long for the form was left out of it (`views._too_long_to_edit`),
        # and has to stay out of the redrawn one too rather than come back as an empty input.
        def read(reader):
            return _with_unshown_long_text(reader(values), values, channel_id, config_name,
                                           section, row, fingerprint)
        if section == "conditions":
            view = views.condition_row_view(_meta(configs), channel_id, config_name, row,
                                            read(fields.read_condition_row),
                                            fingerprint=fingerprint)
        else:
            pending = _with_variable_inserted(values, read(fields.read_button_row))
            view = views.button_row_view(_meta(configs), channel_id, config_name, row, pending,
                                         variables_expanded=expanded, fingerprint=fingerprint)
    elif section in fields.SECTIONS:
        pending = {**config, **fields.read_section_values(values, section)}
        if escalation_kind_changed:
            # Button labels and rule names occupy different namespaces.
            previous = values.get(fields.block_id("escalation_target"), {})
            target_type = next((entry.get("type") for entry in previous.values()), None)
            expected = ("multi_static_select" if pending["escalation_kind"] == "config"
                        else "static_select")
            if target_type != expected:
                pending["escalation_target"] = ""
        # A redraw triggered by the variable picker is the insertion: the field grows by the
        # variable that was chosen, and the redraw is what puts it on screen.
        pending = _with_variable_inserted(values, pending)
        if fields.block_id("calendar_url") in values:
            pending[fields.TYPED_CALENDAR_URL] = True
        template_block = fields.block_id(fields.BLOCK_TARGET_TEMPLATE)
        if template_block in values:
            # Not a config field: it only decides whether the target is typed or picked.
            pending[fields.BLOCK_TARGET_TEMPLATE] = bool(fields.read_block(values, template_block))
        view = views.section_view(_meta(configs), channel_id, config_name, section, pending,
                                  variables_expanded=expanded)
    else:
        return None
    return view


# --- view_submission -------------------------------------------------------------------

def _submitted_block_ids(view: dict) -> list[str]:
    """The input blocks the submitted view actually had, in the order it showed them.

    Read from `state.values` rather than from the view's `blocks`: those keys are exactly the
    input blocks, Slack always sends them with a submission, and they arrive in block order —
    so the first of them is the block a leftover error is folded onto.
    """
    return list(_values(view))


def _errors_for(view: dict, errors: dict, row_key: str = "", row_block_id: str = "") -> dict:
    block_ids = _submitted_block_ids(view)
    mapped = fields.map_errors(errors, block_ids, block_ids[0] if block_ids else "",
                               row_key, row_block_id)
    physical = _input_ids(view)
    return {physical.get(key, key): message for key, message in mapped.items()}


# Slack fails a submission it has no answer to within three seconds. The checks and the write
# behind a save usually take a fraction of that, but a cold membership cache or a rate-limited
# lookup (both retried) can take longer — so the answer is given in time regardless.
_ACK_DEADLINE_SECONDS = 2.5


class _DeadlineAck:
    """An `ack` that is sent once; what the handler acks after the deadline is kept instead."""

    def __init__(self, ack):
        self._ack = ack
        self.sent = False
        self.late: dict | None = None

    async def __call__(self, **kwargs) -> None:
        if self.sent:
            self.late = kwargs
            return
        self.sent = True
        await self._ack(**kwargs)


async def handle_view_submission(app: AsyncApp, ack, body: dict) -> None:
    """A form was saved. Acks with the errors, or with the view to land on — within Slack's
    deadline: a save still running then is answered with the same form, marked as saving, and
    the outcome replaces it once the save has finished.
    """
    view_id = (body.get('view') or {}).get('id') or ""
    if view_id and view_id in state._apphome_saves_in_flight:
        # The form stays submittable while a slow save runs (see below); a second Save of it
        # would apply the same change twice — an Add form, a second row.
        submitted = body.get('view') or {}
        await ack(response_action="errors", errors={
            views.first_input_block(submitted): "Still saving the previous Save of this form."})
        return
    if view_id:
        state._apphome_saves_in_flight.add(view_id)
    try:
        await _answer_view_submission(app, ack, body)
    finally:
        state._apphome_saves_in_flight.discard(view_id)


async def _answer_view_submission(app: AsyncApp, ack, body: dict) -> None:
    deadline_ack = _DeadlineAck(ack)
    work = asyncio.ensure_future(_handle_view_submission(app, deadline_ack, body))
    await asyncio.wait({work}, timeout=_ACK_DEADLINE_SECONDS)
    if work.done() or deadline_ack.sent:
        await work
        return
    deadline_ack.sent = True
    submitted = body.get('view') or {}
    await ack(response_action="update", view=views.with_status(
        submitted, "_Saving… this takes longer than usual._"))
    await work
    await _show_late_outcome(app, submitted, deadline_ack.late)


async def _show_late_outcome(app: AsyncApp, submitted: dict, late: dict | None) -> None:
    """Replace the form marked as saving with what the save would have acked.

    A refusal puts the form back, with the reasons on top: the inputs keep their ids, so Slack
    keeps what was typed into them, and the form can be corrected and saved again.
    """
    late = late or {}
    if late.get('response_action') == "errors":
        outcome = views.with_status(submitted, "*Not saved:*\n" + "\n".join(
            f"• {message}" for message in (late.get('errors') or {}).values()))
    elif late.get('response_action') == "update" and late.get('view'):
        outcome = late['view']
    else:
        # A plain ack would have closed the form; the view underneath is already refreshed.
        outcome = views.notice_view("Saved", "Saved. Use Back to return.")
    try:
        await app.client.views_update(view_id=submitted.get('id') or "", view=outcome)
    except SlackApiError as e:
        log_error("Could not show the outcome of a slow save:", e)


async def _handle_view_submission(app: AsyncApp, ack, body: dict) -> None:
    view = body.get('view') or {}
    callback_id = view.get('callback_id') or ""
    kind = callback_id.rpartition(':')[2]
    target = fields.decode_meta(view.get('private_metadata') or "")
    channel_id = target.get('channel_id', "")
    user_id = (body.get('user') or {}).get('id') or ""
    values = _values(view)

    # A long rule name travels as a stand-in (`fields.option_value`); one drawn before a
    # restart reads back through the names on record.
    fields.remember_option_values(_configs(channel_id).keys())
    refusal = await _edit_refusal(app, channel_id, user_id)
    if refusal:
        log_warning(f"Config UI: refused a save, {refusal}.")
        await ack(response_action="update",
                  view=views.notice_view("Not allowed", f"This change was not saved: {refusal}."))
        return

    try:
        await _dispatch_submission(app, ack, view, values, target, kind, user_id)
    except fields.UnresolvedOption:
        await ack(response_action="errors", errors={
            views.first_input_block(view): "This form names a rule that is no longer there. "
                                           "Close it and open it again."})
        return
    await _refresh_home_if_open(app, user_id)


async def _dispatch_submission(app: AsyncApp, ack, view: dict, values: dict, target: dict,
                               kind: str, user_id: str) -> None:
    if kind == views.VIEW_SECTION:
        await _submit_section(app, ack, view, values, target, user_id)
    elif kind in (views.VIEW_CONDITION_ROW, views.VIEW_BUTTON_ROW):
        await _submit_row(app, ack, view, values, target, kind, user_id)
    elif kind in (views.VIEW_NEW_RULE, views.VIEW_RENAME_RULE):
        await _submit_name(app, ack, view, values, target, kind)
    elif kind == views.VIEW_IMPORT:
        await _submit_import(app, ack, view, values, target, user_id)
    elif kind == views.VIEW_DELETE_ROW:
        await _submit_delete_row(app, ack, view, target, user_id)
    else:
        await ack()


async def _submit_section(app: AsyncApp, ack, view: dict, values: dict, target: dict,
                          user_id: str) -> None:
    channel_id, config_name = target['channel_id'], target['config_name']
    section = target.get('section', "")
    if section not in fields.SECTIONS:
        await ack()
        return
    teams_block = fields.block_id("included_teams")
    if (fields.read_block(values, fields.block_id(fields.BLOCK_TEAM_MODE)) == fields.TEAM_MODE_ONLY
            and teams_block in values and not fields.read_block(values, teams_block)):
        # Stored, "only these teams" with no team is no restriction at all — the opposite of
        # what was picked.
        await ack(response_action="errors", errors={
            teams_block: "Pick at least one team, or choose all teams."})
        return
    ok, errors = await _apply(app, channel_id, config_name,
                              fields.read_section_values(values, section), user_id)
    if not ok:
        await ack(response_action="errors", errors=_errors_for(view, errors))
        return
    # Popped, and the view underneath rebuilt from what was just stored — so the summary the
    # user lands back on is the saved one rather than the one the form was opened with.
    await _pop_to(app, ack, view, _section_landing(channel_id, config_name, section))


async def _submit_row(app: AsyncApp, ack, view: dict, values: dict, target: dict,
                      kind: str, user_id: str) -> None:
    channel_id, config_name = target['channel_id'], target['config_name']
    section = "conditions" if kind == views.VIEW_CONDITION_ROW else "buttons"
    index = target.get('row')
    index = 0 if index is None else index
    block_ids = _submitted_block_ids(view)
    if section == "conditions":
        row = fields.read_condition_row(values)
        landing = fields.condition_row_error_block(block_ids, row.get('operator', ""))
    else:
        row = fields.read_button_row(values)
        landing = fields.button_row_error_block(block_ids, row.get('label', ""))
    row = _with_unshown_long_text(row, values, channel_id, config_name, section, index,
                                  target.get('fingerprint', ""))
    ok, errors = await _apply_rows(app, channel_id, config_name, section, index, row, user_id,
                                   target.get('fingerprint', ""))
    if not ok:
        await ack(response_action="errors",
                  errors=_errors_for(view, errors, f"{section}.{index}", landing))
        return
    await _pop_to(app, ack, view, _list_view(channel_id, config_name, section))


def _with_unshown_long_text(row: dict, values: dict, channel_id: str, config_name: str,
                            section: str, index: int, fingerprint: str) -> dict:
    """`row`, with a stored text the form could not show (`views._too_long_to_edit`) put back.

    A missing input otherwise reads as empty, and a row is written whole.
    """
    if fingerprint == fields.NEW_ROW:
        return row
    stored_rows = (_configs(channel_id).get(config_name) or {}).get(section) or []
    stored = stored_rows[index] if 0 <= index < len(stored_rows) else {}
    for field in ("value",):
        kept = stored.get(field)
        if fields.block_id(field) not in values and views.hidden_from_form(kept):
            row = {**row, field: kept}
    return row


async def _submit_name(app: AsyncApp, ack, view: dict, values: dict, target: dict,
                       kind: str) -> None:
    channel_id, config_name = target['channel_id'], target['config_name']
    name = fields.read_block(values, fields.block_id(fields.BLOCK_NAME))
    name = str(name or "").strip()
    if kind == views.VIEW_NEW_RULE:
        ok, message = await webui_backend.ui_create_config(app, channel_id, name)
    else:
        ok, message = await webui_backend.ui_rename_config(app, channel_id, config_name, name)
    if not ok:
        await ack(response_action="errors",
                  errors={fields.block_id(fields.BLOCK_NAME): message})
        return
    # A rename was pushed onto the hub and pops back onto it; a new rule opened the modal in
    # the first place, so there is nothing under it and `_pop_to` updates it in place.
    await _pop_to(app, ack, view, _hub(channel_id, name))


async def _submit_import(app: AsyncApp, ack, view: dict, values: dict, target: dict,
                         user_id: str) -> None:
    """Create or replace a rule from a pasted export.

    Unlike a section save this does *not* overlay onto the stored rule: an export carries only
    the settings that differ from the defaults, so the payload goes to
    `validate_config_payload` as it is and everything it leaves out goes back to its default.
    That is the same semantics `config import` has, and it is what makes an export a complete
    description of a rule rather than a patch on whatever was there before.
    """
    channel_id = target['channel_id']
    name_block = fields.block_id(fields.BLOCK_NAME)
    json_block = fields.block_id(fields.BLOCK_IMPORT)
    name = str(fields.read_block(values, name_block) or "").strip()
    pasted = str(fields.read_block(values, json_block) or "")

    settings, envelope_name, error = configexport.read_payload(
        pasted, webui_backend.ui_meta()['slash_command'])
    if error:
        await ack(response_action="errors", errors={json_block: error[:fields.LEFTOVER_LIMIT]})
        return
    unknown = configexport.unknown_settings(settings)
    if unknown:
        await ack(response_action="errors", errors={
            json_block: "Unknown setting(s) in the import: " + ", ".join(unknown) + "."})
        return
    settings = configexport.normalized_settings(settings)

    name = name or envelope_name
    # The payload itself, not the snapshot: validation starts from a full `DEFAULT_CONFIG`, so
    # a setting the export omits is reset rather than kept. A new rule is created from it in
    # one write, so it never runs with the defaults first.
    if name in _configs(channel_id):
        ok, errors = await webui_backend.ui_apply_config(app, channel_id, name, settings, user_id)
    else:
        ok, errors = await webui_backend.ui_create_config_from(app, channel_id, name, settings,
                                                              user_id)
    if not ok:
        if set(errors) == {'name'}:
            await ack(response_action="errors", errors={name_block: errors['name']})
            return
        # Every error here is about a setting no block of this form shows, so they all fold
        # onto the paste field — which is where the offending text actually is.
        await ack(response_action="errors",
                  errors=fields.map_errors(errors, [name_block, json_block], json_block))
        return
    log(f"Config UI: imported rule `{name}` in channel {channel_id}.")
    await _pop_to(app, ack, view, _hub(channel_id, name))


# --- block_suggestion -----------------------------------------------------------------

async def handle_options(app: AsyncApp, ack, body: dict) -> None:
    """Options for an `external_select`. Teams are the only unbounded list."""
    parts = _parts(body.get('action_id') or "")
    query = str(body.get('value') or "").strip().casefold()
    if len(parts) < 2 or parts[0] != 'options':
        await ack(options=[])
        return
    # One deadline for the whole answer, the check of who asks included (see below).
    deadline = time.monotonic() + _OPTIONS_DEADLINE_SECONDS
    # Team names and the OpsGenie schedules are instance-wide data, for the same people the
    # forms that ask for them are for. A check still running at the deadline goes on (it fills
    # the account cache for the next keystroke), but this request gets nothing.
    checking = asyncio.ensure_future(
        access.command_refusal(app, (body.get('user') or {}).get('id') or ""))
    try:
        refusal = await asyncio.wait_for(asyncio.shield(checking), _OPTIONS_DEADLINE_SECONDS)
    except asyncio.TimeoutError:
        await ack(options=[])
        return
    if refusal:
        log_warning(f"Config UI: refused the options, {refusal}.")
        await ack(options=[])
        return
    if parts[1] == 'teams':
        await _ack_options(ack, webui_backend.ui_meta()['teams'], query)
        return
    if parts[1] == 'channels':
        await _ack_channel_options(app, ack, (body.get('user') or {}).get('id') or "", query,
                                   max(0.0, deadline - time.monotonic()))
        return
    if parts[1] == 'opsgenie_schedule_name':
        await _ack_options(ack, await _schedule_names(max(0.0, deadline - time.monotonic())),
                           query)
        return
    await ack(options=[])


# Slack gives up on an options request it has no answer to within three seconds, and every
# keystroke in the typeahead is one. The schedules are read once per TTL, and a read that takes
# longer than the deadline goes on in the background while the request gets what is known.
_OPTIONS_DEADLINE_SECONDS = 2.5
_SCHEDULE_NAMES_TTL = 300.0


async def _schedule_names(budget: float = _OPTIONS_DEADLINE_SECONDS) -> list[str]:
    cached = state._opsgenie_schedule_names
    if cached and time.monotonic() - cached[0] < _SCHEDULE_NAMES_TTL:
        return cached[1]
    refresh = state._opsgenie_schedule_refresh
    if refresh is None or refresh.done():
        refresh = state._opsgenie_schedule_refresh = asyncio.ensure_future(_read_schedule_names())
    try:
        return await asyncio.wait_for(asyncio.shield(refresh), budget)
    except asyncio.TimeoutError:
        log_warning("Config UI: the OpsGenie schedules are still loading; offering what is known.")
        return cached[1] if cached else []


async def _read_schedule_names() -> list[str]:
    names, error = await opsgenie.list_schedule_names(opsgenie.load_opsgenie_tokens().api)
    if error:
        # An empty list is all Slack accepts here; the reason belongs in the log, where an
        # operator sees it, rather than dressed up as a schedule nobody can pick. Not cached, so
        # the next request tries again.
        log_warning(f"Config UI: could not list the OpsGenie schedules: {error}")
        cached = state._opsgenie_schedule_names
        return cached[1] if cached else []
    state._opsgenie_schedule_names = (time.monotonic(), names)
    return names


async def _ack_channel_options(app: AsyncApp, ack, user_id: str, query: str,
                               budget: float) -> None:
    """The Home tab's searched channel picker: the asker's own configurable channels."""
    async def listed():
        user = await slackcache.get_user_by_id(app, user_id)
        return await webui_backend.list_user_config_channels(app, user) if user else []
    try:
        channels = await asyncio.wait_for(listed(), budget)
    except asyncio.TimeoutError:
        channels = []
    matched = [channel for channel in channels if query in channel['name'].casefold()]
    await ack(options=[{"text": {"type": "plain_text", "text": f"#{channel['name']}"[:75]},
                        "value": channel['id']}
                       for channel in matched[:views.SLACK_OPTION_LIMIT]])


async def _ack_options(ack, values, query: str) -> None:
    matched = [value for value in values if query in value.casefold()]
    await ack(options=[{"text": {"type": "plain_text", "text": value[:75]}, "value": value}
                       for value in matched[:views.SLACK_OPTION_LIMIT]])
