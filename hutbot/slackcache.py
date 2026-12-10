"""Slack channel/user/usergroup lookups backed by the in-memory caches in ``state``."""

import asyncio
import datetime
import json
import os
import time

from slack_bolt.async_app import AsyncApp

from employee_list import (
    EMPLOYEE_MAPPING_IGNORE,
    GROUP_SOURCE_DIRECTORY,
    employee_credentials,
    fetch_employees,
    load_employee_mappings,
    load_employees,
    load_employees_from_disk,
    load_usergroup_mappings,
    normalize_id,
    normalize_real_name,
    normalize_real_name_with_diagraphs,
    normalize_user_name,
)
from slack_sdk.errors import SlackApiError

from logutil import log, log_error, log_origin, log_warning
import retryutil

from . import state
from .constants import SLACK_SYSTEM_USER_IDS, TEAM_UNKNOWN
from .models import Channel, User, Usergroup
from .textutil import log_debug

# Slack member ids per channel, cached briefly so listing a user's
# channels doesn't hammer conversations.members on every UI request.
_CHANNEL_MEMBERS_TTL = 300.0
# What a conversation is, on the same footing and for the same reason: a rule list needs one
# lookup per conversation, and neither a rename nor a channel the bot just joined is urgent, so
# serving a slightly stale answer costs nothing.
_CHANNEL_INFO_TTL = 300.0

# Slack's way of saying a conversation is not visible to this bot, rather than that the call
# went wrong. Both are definite answers — a bot does not get back into a channel or unarchive
# one by asking again — so they are cached like a successful lookup. Anything else is a fault
# and stays uncached, so a rate limit or a network blip is not written off for a whole TTL.
_CHANNEL_ABSENT_ERRORS = frozenset({'channel_not_found', 'is_archived'})

# Local times of day (the container's TZ) the user caches are rebuilt at, so team changes and new
# employee records reach a running process; `off` keeps what startup read.
USER_CACHE_REFRESH_ENV = 'HUTBOT_USER_CACHE_REFRESH_TIMES'
_USER_CACHE_REFRESH_TIMES = (datetime.time(6, 0), datetime.time(12, 0), datetime.time(20, 0))
# A rebuild that fails is tried again this soon rather than at the next time of day.
_USER_CACHE_RETRY_SECONDS = 15 * 60


async def get_channel_by_id(app: AsyncApp, channel_id: str) -> Channel:
    if channel_id not in state.channel_config:
        state.channel_config[channel_id] = {}

    name = await get_channel_name(app, channel_id)
    configs = state.channel_config[channel_id]

    return Channel(id=channel_id, name=name, configs=configs)


async def get_channel_info(app: AsyncApp, channel_id: str) -> dict:
    """What `conversations.info` says about a conversation, cached for _CHANNEL_INFO_TTL.

    `{}` when the lookup failed — which is the answer for a private channel the bot is not in,
    where Slack reports `channel_not_found` rather than a channel with `is_member: false`. A
    failure is not cached, so a conversation the bot momentarily could not read is asked again
    rather than written off for the next five minutes.
    """
    now = time.monotonic()
    cached = state._channel_info_cache.get(channel_id)
    if cached and (now - cached[0]) < _CHANNEL_INFO_TTL:
        return cached[1]
    try:
        response = await retryutil.retry_async(
            lambda: app.client.conversations_info(channel=channel_id),
            what=f"Reading the details of channel {channel_id}")
        info = response.get('channel') or {}
        if info:
            # Cached even when it carries no name: a DM has none, and that is a stable answer
            # rather than a failed lookup.
            state._channel_info_cache[channel_id] = (now, info)
            return info
    except SlackApiError as e:
        error = ((e.response or {}) if not isinstance(e.response, str) else {}).get('error', '')
        if error in _CHANNEL_ABSENT_ERRORS:
            # Cached, and a warning rather than an error: every rule list asks about every
            # conversation it knows, so without this a channel the bot has left logs a stack
            # of failures on every render for as long as its entry survives.
            state._channel_info_cache[channel_id] = (now, {})
            log_warning(f"Channel {channel_id} is not visible to the bot ({error}); "
                        f"leaving it out of the configurable channels.")
            return {}
        log_error(f"Failed to get channel details for {channel_id}", e)
    except Exception as e:
        log_error(f"Failed to get channel details for {channel_id}", e)

    return {}


async def get_channel_name(app: AsyncApp, channel_id: str) -> str:
    """A channel's name, or the id — which is what every caller prints when there is no name."""
    info = await get_channel_info(app, channel_id)
    return info.get('name') or channel_id


async def is_configurable_channel(app: AsyncApp, channel_id: str) -> bool:
    """Whether a conversation is a channel a rule can sensibly live in.

    A DM and a group DM are destinations an action posts *to*, never places to configure: the
    bot reads their messages (to cancel a reminder, to handle a button press) and
    `get_channel_by_id` therefore knows them, but a rule there would have nothing to watch.
    Note that a group DM reports `is_channel` as well as `is_mpim`, so it has to be excluded by
    name rather than by the absence of `is_channel`. A private channel from before Slack merged
    the two kinds can report `is_group` instead of `is_channel`, and counts as a channel.

    A channel the bot has left is excluded too. Its rules are kept and disabled — they come
    back when the bot is invited again — but until then it can neither post there nor read the
    channel's name, so offering it for editing only invites changes that can never fire.
    """
    info = await get_channel_info(app, channel_id)
    return bool(info.get('is_channel') or info.get('is_group')) and not info.get('is_mpim') \
        and not info.get('is_im') and bool(info.get('is_member'))


async def get_message_permalink(app: AsyncApp, channel: Channel, ts: str) -> str:
    permalink = ""
    try:
        response = await retryutil.retry_async(
            lambda: app.client.chat_getPermalink(channel=channel.id, message_ts=ts),
            what=f"Reading the permalink of message {ts} in #{channel.name}")

        permalink = response.get('permalink', '')
    except Exception as e:
        log_error(f"Failed to get permalink for message {ts} in channel #{channel.name}:", e)

    return permalink


async def update_usergroup_cache(app: AsyncApp) -> None:
    if not state.usergroup_id_cache or not state.id_usergroup_cache:
        try:
            response = await retryutil.retry_async(
                lambda: app.client.usergroups_list(),
                what="Fetching the Slack usergroup list")
            usergroups = response['usergroups']
            for usergroup in usergroups:
                if usergroup.get('date_deleted', 0) == 0:
                    usergroup_id = usergroup.get('id', '')
                    usergroup_handle = usergroup.get('handle', '')
                    usergroup_name = usergroup.get('name', '')
                    state.usergroup_id_cache[usergroup_handle] = Usergroup(id=usergroup_id, handle=usergroup_handle, name=usergroup_name)
                    state.id_usergroup_cache[usergroup_id] = Usergroup(id=usergroup_id, handle=usergroup_handle, name=usergroup_name)
        except Exception as e:
            log_error("Failed to fetch usergroup list:", e)


def build_user(user: dict, employees: dict, mappings: dict) -> tuple[str, User]:
    user_id = user.get('id', '')
    user_name = normalize_id(user.get('name', ''))
    mapped_name = mappings.get(user_name, '')
    # The ignore sentinel is not a name: renaming the user to it would key the caches in
    # `cache_user` under "-" and make `get_user_by_name` lose them.
    user_is_ignored = mapped_name == EMPLOYEE_MAPPING_IGNORE
    if mapped_name and not user_is_ignored:
        log(f"Applying employee mapping: {user_name} -> {mapped_name}")
        user_name = mapped_name
    user_name_normalized = normalize_user_name(user_name)
    user_email = normalize_id(user.get('profile', {}).get('email', ''))
    user_email_alias = normalize_id(user_email.split('@')[0])
    user_email_alias_normalized = normalize_user_name(user_email_alias)
    user_real_name = user.get('real_name', '').strip()
    user_real_name_normalized = normalize_real_name(user_real_name)
    user_is_bot = bool(user.get('is_bot')) or user_id in SLACK_SYSTEM_USER_IDS
    user_team = TEAM_UNKNOWN
    user_key = None

    if len(employees) > 0 and not user_is_bot:
        if mapped_name and not user_is_ignored:
            # An explicit mapping names the employee; nothing else is asked.
            user_key = mapped_name if mapped_name in employees else None
        elif user_email:
            # The Slack address and the directory's are the same mailbox, so this is the one
            # match that cannot pick a namesake: `l.meyer-lang` is `lmeyerlang` in the
            # directory, and `e.schmidt` would match whichever Schmidt's name came closest.
            user_key = next((key for key, employee in employees.items()
                             if normalize_id(str(employee.get('mail') or '')) == user_email), None)
        if not user_key:
            # Try different variations of the username to find a match in employees
            user_key_candidates = [
                user_name,
                user_name_normalized,
                user_email_alias,
                user_email_alias_normalized
            ]
            user_key = next((k for k in user_key_candidates if k in employees), None)

        if not user_key:
            # loop through all employees and try to match some form of the real name
            for employee_key, employee in employees.items():
                employee_real_name = employee.get('fullname', '').strip()
                employee_real_name_normalized = normalize_real_name(employee_real_name)
                employee_real_name_super_normalized = normalize_real_name_with_diagraphs(employee_real_name)
                user_real_name_super_normalized = normalize_real_name_with_diagraphs(user_real_name)
                if employee_real_name_normalized == user_real_name_normalized or \
                employee_real_name_super_normalized == user_real_name_normalized or \
                employee_real_name_super_normalized == user_real_name_super_normalized:
                    user_key = employee_key
                    # finally!
                    break
            # Once per account and process: the user cache is rebuilt on a timer, and an
            # account the employee list does not know stays unknown turn after turn.
            if not user_key and not user_is_ignored and user_id not in state.unmapped_user_warnings:
                state.unmapped_user_warnings.add(user_id)
                user_json = json.dumps(user)
                if len(user_json) > 100:
                    user_json = user_json[:97] + '...'
                log_warning(f"Failed to map user @{user_name} to a employee: {user_json}")

        if user_key:
            user_team = employees[user_key].get('group', '').strip()

    # A team from a mapped Slack user group, for anyone Atlas itself gives no group: no employee
    # record, a record without a group, or one only the CardDAV department placed. Atlas's own
    # group — and a hand-written fallback-file record — always wins.
    if not user_is_bot and not user_is_ignored:
        record = employees.get(user_key) if user_key else None
        from_atlas = bool(record and str(record.get('group') or '').strip()
                          and record.get('group_source') != GROUP_SOURCE_DIRECTORY)
        usergroup_team = state.usergroup_teams.get(user_id)
        if usergroup_team and not from_atlas:
            user_team = usergroup_team

    return user_email, User(id=user_id, name=user_name, team=user_team, real_name=user_real_name, is_bot=user_is_bot)


def cache_user(user_email: str, u: User) -> None:
    state.user_id_cache[u.name] = u
    if user_email:
        state.user_email_cache[user_email] = u
    state.id_user_cache[u.id] = u
    if u.team not in state.team_cache:
        state.team_cache.add(u.team)


async def update_user_cache(app: AsyncApp) -> None:
    """Fill the user caches from `users.list`, or leave them as they were.

    `users.list` is paginated and rate limited, and the caches are only refilled while they
    are empty — so a page that fails has to leave them empty too. Writing each page as it
    arrives would leave a half-filled cache that looks filled, and the process would run out
    its life resolving half the workspace to bare ids with no way to notice or repair it.
    Everything is therefore collected first and committed in one go, once every page is in.
    """
    if not state.user_id_cache or not state.user_email_cache or not state.id_user_cache:
        fetched = await _fetch_workspace_users(app, await load_employees())
        if fetched is None:
            # Nothing has been written yet, so the caches stay empty and the next lookup
            # runs this again rather than settling for what one page happened to carry.
            return
        for user_email, user in fetched:
            cache_user(user_email, user)


async def refresh_usergroup_teams(app: AsyncApp) -> None:
    """Rebuild `state.usergroup_teams` from the user groups EMPLOYEE_LIST_USERGROUP_MAPPINGS names.

    A mapping's key is a whole user group handle, compared ignoring case (`ops` fits `@ops` and
    `@OPS`, never `@cloud-ops`). Mappings are tried in the order written, so the first that fits
    a user decides.
    Without mappings the table is emptied; when the user groups cannot be read the previous table
    is kept, since a team taken away is worse than one a few hours old.
    """
    mappings = load_usergroup_mappings()
    if not mappings:
        state.usergroup_teams = {}
        return
    try:
        response = await retryutil.retry_async(
            lambda: app.client.usergroups_list(include_users=True),
            what="Fetching the Slack user groups and their members")
    except Exception as e:
        log_error("Failed to fetch the Slack user groups for EMPLOYEE_LIST_USERGROUP_MAPPINGS:", e)
        return
    usergroups = [g for g in response.get('usergroups') or []
                  if isinstance(g, dict) and not g.get('date_delete')]
    teams: dict[str, str] = {}
    for handle, team in mappings:
        matched = [g for g in usergroups if str(g.get('handle') or '').lower() == handle]
        if not matched:
            log_warning(f"No Slack user group has the handle '@{handle}' (EMPLOYEE_LIST_USERGROUP_MAPPINGS).")
        for usergroup in matched:
            for user_id in usergroup.get('users') or []:
                teams.setdefault(user_id, team)
    state.usergroup_teams = teams
    log(f"{len(teams)} Slack users are in a user group EMPLOYEE_LIST_USERGROUP_MAPPINGS maps to a team.")


async def _fetch_workspace_users(app: AsyncApp, employees: dict) -> list[tuple[str, User]] | None:
    """Every human member of the workspace from `users.list`, or ``None`` when a page failed."""
    await refresh_usergroup_teams(app)
    mappings = load_employee_mappings()
    fetched: list[tuple[str, User]] = []
    try:
        cursor = None
        while True:
            response = await retryutil.retry_async(
                lambda cursor=cursor: app.client.users_list(cursor=cursor, limit=200),
                what="Fetching the Slack user list")
            for user in response['members']:
                if not user.get('deleted') and \
                   not user.get('is_bot', False) and \
                   not user.get('is_restricted', False) and \
                   user.get('id', '') != 'USLACKBOT':
                    fetched.append(build_user(user, employees, mappings))
            cursor = response.get('response_metadata', {}).get('next_cursor')
            if not cursor:
                break
    except Exception as e:
        log_error("Failed to fetch user list:", e)
        return None
    return fetched


def user_cache_refresh_times() -> tuple[datetime.time, ...]:
    """The local times of day the user caches are rebuilt at; empty for `off`.

    Read from a comma-separated `HH:MM` list. An unusable entry is reported and skipped; a value
    with no usable entry at all falls back to the default times.
    """
    raw = (os.environ.get(USER_CACHE_REFRESH_ENV) or "").strip()
    if not raw:
        return _USER_CACHE_REFRESH_TIMES
    if raw.lower() == "off":
        return ()
    times = set()
    for entry in raw.split(","):
        try:
            parsed = datetime.time.fromisoformat(entry.strip())
            # Local wall-clock times only: an offset (`06:00Z`) would make the comparison with
            # the naive local clock raise outside the loop's handler and end the refresh task.
            if parsed.tzinfo is not None:
                raise ValueError(entry)
            times.add(parsed.replace(second=0, microsecond=0))
        except ValueError:
            log_warning(f"Ignoring invalid time `{entry.strip()}` in {USER_CACHE_REFRESH_ENV}; "
                        "expected HH:MM.")
    if not times:
        return _USER_CACHE_REFRESH_TIMES
    return tuple(sorted(times))


def next_user_cache_refresh(now: datetime.datetime, times: tuple[datetime.time, ...]) -> datetime.datetime:
    """The first of `times` after `now`, both naive local time; tomorrow's first once today's are past."""
    for day in (now.date(), now.date() + datetime.timedelta(days=1)):
        for at in times:
            candidate = datetime.datetime.combine(day, at)
            if candidate > now:
                return candidate
    raise ValueError("no refresh times")


async def refresh_user_cache(app: AsyncApp) -> bool:
    """Rebuild the user caches from a fresh employee list and `users.list`.

    `update_user_cache` fills the caches only while they are empty, so without this a team
    change, a new hire's employee record or a deactivated account would wait for the next
    restart. The new caches are built aside and swapped in without an `await` in between, so
    no lookup sees them half-filled; a failed fetch keeps the old ones whole.

    Bots are carried over: `users.list` leaves them out, and they enter the caches only on
    demand. Guests and accounts gone from the workspace are dropped; a guest is looked up by
    id again the next time one writes. Returns whether the caches were replaced.
    """
    employees = await fetch_employees()
    if employees is None:
        if employee_credentials()[0]:
            # The directory is down. Its disk cache may be gone too and leave only the fallback
            # records, and rebuilding from those would wipe every other team the caches know.
            # The next turn tries again.
            log_warning("Keeping the user cache: the employee directory could not be read.")
            return False
        # No directory configured: the disk cache and the fallback file are all there is.
        employees = await load_employees_from_disk()
    fetched = await _fetch_workspace_users(app, employees)
    if not fetched:
        # An empty member list is no answer either: keep the caches the process already has.
        return False

    def _bots(cache: dict) -> dict:
        return {key: u for key, u in cache.items() if u.is_bot}

    by_name, by_email, by_id = _bots(state.user_id_cache), _bots(state.user_email_cache), _bots(state.id_user_cache)
    for user_email, u in fetched:
        by_name[u.name] = u
        if user_email:
            by_email[user_email] = u
        by_id[u.id] = u
    team_changes = sum(1 for uid, u in by_id.items()
                       if uid in state.id_user_cache and state.id_user_cache[uid].team != u.team)

    for cache, fresh in ((state.user_id_cache, by_name), (state.user_email_cache, by_email),
                         (state.id_user_cache, by_id)):
        cache.clear()
        cache.update(fresh)
    state.team_cache.clear()
    state.team_cache.update(u.team for u in by_id.values())
    log(f"User cache refreshed: {len(fetched)} users, {team_changes} team changes.")
    return True


async def run_user_cache_refresh_loop(app: AsyncApp) -> None:
    """Rebuild the user caches at the refresh times; the startup fill is `update_user_cache`.

    Never lets a failure end the loop. A failed rebuild is tried again after
    `_USER_CACHE_RETRY_SECONDS` (or at the next refresh time, if that comes first), and until one
    succeeds the caches from the last good rebuild stay in place.
    """
    times = user_cache_refresh_times()
    if not times:
        return
    log(f"User cache refresh scheduled daily at {', '.join(t.strftime('%H:%M') for t in times)} local time.")
    retry_at = None
    while True:
        # Naive local time, turned into a timestamp through the local zone: a day that changes
        # to or from daylight saving time still refreshes at the wall-clock times asked for.
        target = next_user_cache_refresh(datetime.datetime.now(), times).timestamp()
        if retry_at is not None:
            target = min(target, retry_at)
        await asyncio.sleep(max(0.0, target - time.time()))
        # A background task with no inbound event behind it, so it names itself for the log
        # lines its refresh writes (see `logutil.log_origin`).
        with log_origin("user cache refresh"):
            try:
                refreshed = await refresh_user_cache(app)
            except asyncio.CancelledError:
                raise
            except Exception as e:
                log_error("Failed to refresh the user cache:", e)
                refreshed = False
        retry_at = None if refreshed else time.time() + _USER_CACHE_RETRY_SECONDS


async def fetch_user_by_id(app: AsyncApp, id: str, channel: Channel | None = None) -> User | None:
    try:
        response = await retryutil.retry_async(
            lambda: app.client.users_info(user=id),
            what=f"Fetching Slack user {id}")
    except Exception as e:
        log_error(f"Failed to fetch user `{id}`:", e)
        return None
    slack_user = response.get('user')
    if not slack_user:
        return None
    log_debug(channel, f"Retrieved user not in cache from Slack API: {json.dumps(slack_user)}")
    employees = await load_employees()
    mappings = load_employee_mappings()
    user_email, user = build_user(slack_user, employees, mappings)
    cache_user(user_email, user)
    return user


def is_bot_id(id: str) -> bool:
    """Whether an id is an app's bot id (`Bxxxx`) rather than a user id (`Uxxxx`/`Wxxxx`)."""
    return bool(id) and id[0] == 'B'


async def fetch_bot_by_id(app: AsyncApp, bot_id: str, channel: Channel | None = None) -> User | None:
    """Resolve a `Bxxxx` bot id, which `users.info` does not accept.

    A message posted by an app carries `bot_id`, and — unless the app posts through a bot user
    — no `user` field at all. That id reaches every lookup that a human sender's would, and
    `users.info` answers `user_not_found` for it, because a bot id is not a user id. `bots.info`
    is the endpoint that takes it.

    An app that *does* have a bot user is resolved to that user, which carries the profile and
    the `is_bot` flag the rest of the code already understands; the answer is then filed under
    the bot id as well, so the next message from the same app is a cache hit either way. An app
    without one (an incoming webhook, a workflow) has nothing but a name, so a user is built
    from it: no email, no employee, no team — the same shape `build_user` gives any bot.
    """
    try:
        response = await retryutil.retry_async(
            lambda: app.client.bots_info(bot=bot_id),
            what=f"Fetching Slack bot {bot_id}")
    except Exception as e:
        log_error(f"Failed to fetch bot `{bot_id}`:", e)
        return None
    bot = response.get('bot') or {}
    log_debug(channel, f"Retrieved bot not in cache from Slack API: {json.dumps(bot)}")

    bot_user_id = bot.get('user_id', '')
    if bot_user_id:
        user = state.id_user_cache.get(bot_user_id) or await fetch_user_by_id(app, bot_user_id, channel)
        if user:
            state.id_user_cache[bot_id] = user
            return user

    bot_name = (bot.get('name') or '').strip()
    if not bot_name:
        log_warning(f"Slack knows bot `{bot_id}` but gave it no name.")
        return None
    # `name` is what `@mentions` and `{{user_name}}` fall back to, so it gets the same
    # normalization a user's handle gets; `real_name` keeps the app's name as it is written.
    user = User(id=bot_id, name=normalize_id(bot_name), real_name=bot_name, team=TEAM_UNKNOWN, is_bot=True)
    cache_user('', user)
    return user


async def fetch_bot_handle(app: AsyncApp, bot_user_id: str) -> str:
    """The handle people actually type to mention the bot, e.g. "Hutbot_DEV".

    ``auth.test`` only reports the bot user's username, which Slack derives from
    the app name by lowercasing it and dropping punctuation ("hutbotdev"). The
    handle shown in the mention autocomplete is the profile display name.
    """
    if not bot_user_id:
        return ""
    try:
        response = await retryutil.retry_async(
            lambda: app.client.users_info(user=bot_user_id),
            what=f"Fetching the bot user {bot_user_id}")
    except Exception as e:
        log_error(f"Failed to fetch the bot user `{bot_user_id}`:", e)
        return ""
    slack_user = response.get('user') or {}
    profile = slack_user.get('profile') or {}
    # Bot users usually have no display name; their `real_name` carries the app's
    # display name ("Hutbot_DEV"), which is what the mention autocomplete offers.
    # `name` is the flattened username and only a last resort.
    candidates = (
        profile.get('display_name'),
        profile.get('display_name_normalized'),
        slack_user.get('real_name'),
        profile.get('real_name'),
        slack_user.get('name'),
    )
    for candidate in candidates:
        if candidate and candidate.strip():
            return candidate.strip()
    return ""


async def get_user_by_id(app: AsyncApp, id: str, channel: Channel | None = None) -> User:
    await update_user_cache(app)
    user = state.id_user_cache.get(id, None)
    if not user:
        # `users.list` carries no bot ids, so a bot is always a miss here on the first message
        # from it — and asking `users.info` about one only ever answers `user_not_found`.
        user = await fetch_bot_by_id(app, id, channel) if is_bot_id(id) else await fetch_user_by_id(app, id, channel)
    if not user:
        user = User(id=id, name=id, team=TEAM_UNKNOWN, real_name='')
    return user


async def get_user_by_name(app: AsyncApp, name: str) -> User:
    await update_user_cache(app)
    user = state.user_id_cache.get(name, None)
    if not user:
        user = User(id=None, name=name, team=TEAM_UNKNOWN, real_name='')
    return user


async def get_user_by_email(app: AsyncApp, email: str) -> User:
    await update_user_cache(app)
    normalized_email = normalize_id(email)
    user = state.user_email_cache.get(normalized_email, None)
    if user:
        return user

    user_alias = normalized_email.split('@')[0]
    return await get_user_by_name(app, user_alias)


async def get_user_by_email_strict(app: AsyncApp, email: str) -> User:
    """Exact-email lookup only — no username fallback.

    Used for web-UI authentication: the lenient ``get_user_by_email`` falls back
    to matching a Slack *username* from the email local-part, which would let a
    proxy-authenticated address like ``alice@external.example`` be authorized as
    Slack user ``alice``. This resolver returns an id-less User on no exact match
    so the UI gate rejects it.
    """
    await update_user_cache(app)
    user = state.user_email_cache.get(normalize_id(email), None)
    if user:
        return user
    return User(id=None, name=email, team=TEAM_UNKNOWN, real_name='')


async def get_usergroup_by_id(app: AsyncApp, id: str) -> Usergroup:
    await update_usergroup_cache(app)
    usergroup = state.id_usergroup_cache.get(id, None)
    if not usergroup:
        usergroup = Usergroup(id=id, handle=id, name=id)
    return usergroup


async def get_usergroup_by_handle(app: AsyncApp, handle: str) -> Usergroup:
    await update_usergroup_cache(app)
    usergroup = state.usergroup_id_cache.get(handle, None)
    if not usergroup:
        usergroup = Usergroup(id=None, handle=handle, name=handle)
    return usergroup


async def get_usergroup_members(app: AsyncApp, usergroup_id: str) -> list[str]:
    try:
        response = await retryutil.retry_async(
            lambda: app.client.usergroups_users_list(usergroup=usergroup_id),
            what=f"Fetching the members of usergroup {usergroup_id}")
        return response.get('users', [])
    except Exception as e:
        log_error(f"Failed to fetch members of usergroup {usergroup_id}:", e)
        return []


async def get_channel_members(app: AsyncApp, channel_id: str) -> set:
    """Set of Slack member ids for a channel, cached for _CHANNEL_MEMBERS_TTL seconds."""
    now = time.monotonic()
    cached = state._channel_members_cache.get(channel_id)
    if cached and (now - cached[0]) < _CHANNEL_MEMBERS_TTL:
        return cached[1]
    members: set = set()
    cursor = None
    try:
        while True:
            response = await retryutil.retry_async(
                lambda cursor=cursor: app.client.conversations_members(channel=channel_id, cursor=cursor, limit=200),
                what=f"Fetching the members of channel {channel_id}")
            members.update(response.get('members', []) or [])
            cursor = response.get('response_metadata', {}).get('next_cursor')
            if not cursor:
                break
    except SlackApiError as e:
        error = ((e.response or {}) if not isinstance(e.response, str) else {}).get('error', '')
        if error in _CHANNEL_ABSENT_ERRORS:
            # A channel the bot cannot see has no members it can name, and asking again will
            # not change that — so the empty answer is cached and stated once, the same way
            # `get_channel_info` treats it. Left uncached it was an error line per listed
            # conversation on every render of a channel list.
            state._channel_members_cache[channel_id] = (now, set())
            log_warning(f"Channel {channel_id} is not visible to the bot ({error}); "
                        f"treating it as having no members.")
            return set()
        log_error(f"Failed to fetch members for channel {channel_id}:", e)
        return cached[1] if cached else set()
    except Exception as e:
        log_error(f"Failed to fetch members for channel {channel_id}:", e)
        return cached[1] if cached else set()
    state._channel_members_cache[channel_id] = (now, members)
    return members


async def is_user_in_channel(app: AsyncApp, channel_id: str, user_id: str) -> bool:
    if not user_id:
        return False
    return user_id in await get_channel_members(app, channel_id)
