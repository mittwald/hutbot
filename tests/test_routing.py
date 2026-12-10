from tests._common import *  # noqa: F401,F403



@pytest.mark.asyncio
async def test_process_command_set_pattern():
    app = AsyncMock()
    channel = Channel(id="C12345", name="general", configs={})
    user = User("U12345", "test", "Test User", "Testers")

    with patch('hutbot.persistence.save_configuration'), patch('hutbot.messaging.send_message') as mock_send_message:
        await set_pattern(app, channel, "default", '".*alarm.*"', "true", user, "")
        assert channel.configs["default"]["pattern"] == ".*alarm.*"
        assert channel.configs["default"]["pattern_case_sensitive"] is True
        mock_send_message.assert_called_with(app, channel, user, "Pattern set to `.*alarm.*` for configuration `default`. (case-sensitive)", "")

    with patch('hutbot.messaging.send_message') as mock_send_message:
        await set_pattern(app, channel, "default", '"*"', None, user, "")
        mock_send_message.assert_called_with(app, channel, user, "Invalid pattern: `nothing to repeat at position 0`", "")



@pytest.mark.asyncio
async def test_process_command_set_pattern_empty():
    app = AsyncMock()
    channel = Channel(id="C12345", name="general", configs={})
    user = User("U12345", "test", "Test User", "Testers")

    with patch('hutbot.persistence.save_configuration'), patch('hutbot.messaging.send_message') as mock_send_message:
        await set_pattern(app, channel, "default", '""', "true", user, "")
        assert channel.configs["default"]["pattern"] == ""
        assert channel.configs["default"]["pattern_case_sensitive"] is True
        mock_send_message.assert_called_with(app, channel, user, "Pattern set to `` for configuration `default`. (case-sensitive)", "")



@pytest.mark.asyncio
async def test_process_command_set_pattern_custom_config():
    app = AsyncMock()
    channel = Channel(id="C12345", name="general", configs={"default": DEFAULT_CONFIG.copy()})
    user = User("U12345", "test", "Test User", "Testers")
    
    with patch('hutbot.persistence.save_configuration'), patch('hutbot.messaging.send_message') as mock_send_message:
        await set_pattern(app, channel, "my-config", '".*alarm.*"', "true", user, "")
        assert channel.configs["my-config"]["pattern"] == ".*alarm.*"
        assert channel.configs["my-config"]["pattern_case_sensitive"] is True
        mock_send_message.assert_called_with(app, channel, user, "Pattern set to `.*alarm.*` for configuration `my-config`. (case-sensitive)", "")



@pytest.mark.asyncio
async def test_handle_channel_message_multi_config_and_pattern():
    app = AsyncMock()
    configs = {
        "config1": {"pattern": ".*alarm.*", "reply_message": "Alarm message"},
        "config2": {"pattern": ".*report.*", "reply_message": "Report message"},
        "config3": {"pattern": ".*nothing.*", "reply_message": "Nothing message"}
    }

    for name, cfg in configs.items():
        for k, v in DEFAULT_CONFIG.items():
            if k not in cfg:
                cfg[k] = v

    channel = Channel(id="C12345", name="general", configs=configs)
    user = User(id="U12345", name="test", real_name="Test User", team="team1")

    with patch('hutbot.datetimefmt.is_work_day', return_value=True), \
         patch('hutbot.scheduling.schedule_reply') as mock_schedule_reply:

        hutbot.state.scheduled_messages.clear()
        await handle_channel_message(app, OPSGENIE_TOKENS, channel, user, "This is an alarm and a report", "1234.1")

        assert mock_schedule_reply.call_count == 2

        snapshot = {"conditions": [], "conditions_mode": "all"}
        calls = [
            call(app, OPSGENIE_TOKENS, channel, configs["config1"], "config1", user, "This is an alarm and a report", "1234.1", conditions_snapshot=snapshot),
            call(app, OPSGENIE_TOKENS, channel, configs["config2"], "config2", user, "This is an alarm and a report", "1234.1", conditions_snapshot=snapshot)
        ]
        mock_schedule_reply.assert_has_calls(calls, any_order=True)



@pytest.mark.asyncio
async def test_multi_cancel_thread_response():
    app = AsyncMock()
    configs = {
        "config1": {**DEFAULT_CONFIG.copy(), "included_teams": ["A"]},
        "config2": {**DEFAULT_CONFIG.copy(), "included_teams": ["B"]},
    }
    channel = Channel(id="C123", name="test-ch", configs=configs)
    user1 = User(id="U1", name="user1", real_name="User One", team="A")
    user2 = User(id="U2", name="user2", real_name="User Two", team="B")
    ts = "12345.6789"

    task1 = AsyncMock()
    task1.cancel = MagicMock()
    task2 = AsyncMock()
    task2.cancel = MagicMock()

    hutbot.state.scheduled_messages.clear()
    hutbot.state.scheduled_messages[(channel.id, ts, "config1")] = ScheduledReply(task=task1, user_id=user1.id)
    hutbot.state.scheduled_messages[(channel.id, ts, "config2")] = ScheduledReply(task=task2, user_id=user1.id)

    with patch('hutbot.slackcache.get_user_by_id', return_value=user1):
        await handle_thread_response(app, channel, user2, ts)

    task1.cancel.assert_called_once()
    task2.cancel.assert_not_called()
    assert list(hutbot.state.scheduled_messages.keys()) == [(channel.id, ts, "config2")]



@pytest.mark.asyncio
async def test_handle_channel_message_ignores_bot_for_configs_without_include_bots():
    app = AsyncMock()
    configs = {
        "bots": {**DEFAULT_CONFIG.copy(), "include_bots": True},
        "humans": {**DEFAULT_CONFIG.copy(), "include_bots": False},
    }
    channel = Channel(id="C12345", name="general", configs=configs)
    bot_user = User(id="B12345", name="alert-bot", real_name="Alert Bot", team="Bots")

    with patch('hutbot.datetimefmt.is_work_day', return_value=True), \
         patch('hutbot.scheduling.schedule_reply') as mock_schedule_reply:
        hutbot.state.scheduled_messages.clear()
        await handle_channel_message(app, OPSGENIE_TOKENS, channel, bot_user, "Alarm", "1234.1", actor_is_bot=True)

    mock_schedule_reply.assert_called_once_with(app, OPSGENIE_TOKENS, channel, configs["bots"], "bots", bot_user, "Alarm", "1234.1",
                                                conditions_snapshot={"conditions": [], "conditions_mode": "all"})



@pytest.mark.asyncio
async def test_route_message_schedules_bot_attachment_text_when_bots_included():
    app = AsyncMock()
    configs = {
        "alerts": {
            **DEFAULT_CONFIG.copy(),
            "include_bots": True,
            "pattern": "FailedTemporalExecutions",
        },
    }
    channel = Channel(id="C12345", name="general", configs=configs)
    bot_user = User(id="B12345", name="alertmanager", real_name="Alertmanager", team="Bots")
    event = {
        "type": "message",
        "subtype": "bot_message",
        "text": "",
        "attachments": [{
            "fallback": "[FIRING:1] FailedTemporalExecutions noisy fallback",
            "text": "Alerts: \n       - 1 removeQueueItemForAbortedOrder temporal executions needs operating.",
            "title": "[FIRING:1] FailedTemporalExecutions",
        }],
        "ts": "1234.1",
        "bot_id": bot_user.id,
        "channel": channel.id,
        "event_ts": "1234.1",
        "channel_type": "channel",
    }

    extracted_text = (
        "[FIRING:1] FailedTemporalExecutions\n"
        "Alerts: \n       - 1 removeQueueItemForAbortedOrder temporal executions needs operating."
    )

    with patch('hutbot.slackcache.get_channel_by_id', return_value=channel), \
         patch('hutbot.slackcache.get_user_by_id', return_value=bot_user), \
         patch('hutbot.datetimefmt.is_work_day', return_value=True), \
         patch('hutbot.persistence.flush_replies_cache', new=AsyncMock()), \
         patch('hutbot.scheduling.schedule_reply') as mock_schedule_reply:
        hutbot.state.scheduled_messages.clear()
        hutbot.state._scheduled_replies_cache.clear()
        await route_message(app, OPSGENIE_TOKENS, event)

    mock_schedule_reply.assert_called_once_with(app, OPSGENIE_TOKENS, channel, configs["alerts"], "alerts", bot_user, extracted_text, "1234.1",
                                                conditions_snapshot={"conditions": [], "conditions_mode": "all"})
    assert hutbot.state._scheduled_replies_cache[(channel.id, "1234.1", "alerts")]["text"] == extracted_text



@pytest.mark.asyncio
async def test_thread_response_by_bot_cancels_only_configs_without_include_bots():
    app = AsyncMock()
    configs = {
        "bots": {**DEFAULT_CONFIG.copy(), "include_bots": True},
        "humans": {**DEFAULT_CONFIG.copy(), "include_bots": False},
    }
    channel = Channel(id="C123", name="test-ch", configs=configs)
    bot_user = User(id="B1", name="alert-bot", real_name="Alert Bot", team="Bots")
    message_user = User(id="U1", name="user1", real_name="User One", team="A")
    ts = "12345.6789"

    task1 = AsyncMock()
    task1.cancel = MagicMock()
    task2 = AsyncMock()
    task2.cancel = MagicMock()

    hutbot.state.scheduled_messages.clear()
    hutbot.state.scheduled_messages[(channel.id, ts, "bots")] = ScheduledReply(task=task1, user_id=message_user.id)
    hutbot.state.scheduled_messages[(channel.id, ts, "humans")] = ScheduledReply(task=task2, user_id=message_user.id)

    with patch('hutbot.slackcache.get_user_by_id', return_value=message_user):
        await handle_thread_response(app, channel, bot_user, ts, actor_is_bot=True)

    task1.cancel.assert_not_called()
    task2.cancel.assert_called_once()
    assert list(hutbot.state.scheduled_messages.keys()) == [(channel.id, ts, "bots")]


@pytest.mark.asyncio
async def test_handle_channel_message_skips_disabled_config():
    app = AsyncMock()
    channel = Channel(id="C12345", name="general", configs={
        "active": {**DEFAULT_CONFIG.copy(), "enabled": True, "wait_time": 0},
        "silent": {**DEFAULT_CONFIG.copy(), "enabled": False, "wait_time": 0},
    })
    user = User("U12345", "test", "Test User", "Testers")

    with patch('hutbot.scheduling.schedule_reply') as mock_schedule, patch('hutbot.persistence.flush_replies_cache'):
        await handle_channel_message(app, OpsGenieTokens(), channel, user, "hello", "1234.1")

    called_config_names = [call[0][4] for call in mock_schedule.call_args_list]
    assert "active" in called_config_names
    assert "silent" not in called_config_names



@pytest.mark.asyncio
async def test_handle_channel_message_enabled_by_default():
    app = AsyncMock()
    config = DEFAULT_CONFIG.copy()
    config.pop("enabled", None)
    channel = Channel(id="C12345", name="general", configs={"default": {**config, "wait_time": 0}})
    user = User("U12345", "test", "Test User", "Testers")

    with patch('hutbot.scheduling.schedule_reply') as mock_schedule, patch('hutbot.persistence.flush_replies_cache'):
        await handle_channel_message(app, OpsGenieTokens(), channel, user, "hello", "1234.1")

    assert mock_schedule.called



# ----- Trigger gating -----

@pytest.mark.asyncio
async def test_handle_channel_message_skips_non_message_trigger():
    app = AsyncMock()
    msg_cfg = DEFAULT_CONFIG.copy()
    sched_cfg = DEFAULT_CONFIG.copy()
    sched_cfg["trigger"] = "schedule"
    channel = _mk_channel({"msg": msg_cfg, "sched": sched_cfg})
    user = User("U1", "test", "Test User", "Testers")
    with patch('hutbot.datetimefmt.is_work_day', return_value=True), \
         patch('hutbot.persistence.flush_replies_cache'), \
         patch('hutbot.scheduling.schedule_reply') as mock_schedule:
        hutbot.state.scheduled_messages.clear()
        await handle_channel_message(app, OPSGENIE_TOKENS, channel, user, "hello", "1.1")
        assert mock_schedule.call_count == 1  # only the message-trigger config



# ----- Slash command registration -----

def test_normalize_slash_command():
    assert normalize_slash_command("") == "/hutbot"
    assert normalize_slash_command("   ") == "/hutbot"
    assert normalize_slash_command(None) == "/hutbot"
    assert normalize_slash_command("/hutbot_dev") == "/hutbot_dev"
    assert normalize_slash_command("hutbot_dev") == "/hutbot_dev"
    assert normalize_slash_command(" hutbot_dev ") == "/hutbot_dev"


def test_register_app_handlers_uses_configured_slash_command():
    app = MagicMock()
    with patch('hutbot.state.slash_command', '/hutbot_dev'):
        register_app_handlers(app)
    assert app.command.call_args.args[0] == "/hutbot_dev"


# ----- Channel membership (bot added / removed) -----

def _membership_configs():
    return {
        "default": {**DEFAULT_CONFIG.copy(), "enabled": True},
        "nightly": {**DEFAULT_CONFIG.copy(), "enabled": True, "trigger": "schedule"},
        "off-by-hand": {**DEFAULT_CONFIG.copy(), "enabled": False},
    }


@pytest.mark.asyncio
async def test_handle_bot_removed_disables_configs_and_cancels_replies():
    app = AsyncMock()
    channel_id = "C12345"
    hutbot.state.channel_config[channel_id] = _membership_configs()
    hutbot.state.channel_config["C99999"] = {"default": {**DEFAULT_CONFIG.copy(), "enabled": True}}

    task = AsyncMock()
    task.cancel = MagicMock()
    other_task = AsyncMock()
    other_task.cancel = MagicMock()
    hutbot.state.scheduled_messages[(channel_id, "1.1", "default")] = ScheduledReply(task=task, user_id="U1")
    hutbot.state.scheduled_messages[("C99999", "2.2", "default")] = ScheduledReply(task=other_task, user_id="U1")
    hutbot.state._scheduled_replies_cache[(channel_id, "1.1", "default")] = {'channel_id': channel_id}

    with patch('hutbot.persistence.save_configuration') as mock_save, \
         patch('hutbot.persistence.flush_replies_cache') as mock_flush, \
         patch('hutbot.buttons.cancel_channel_pending_buttons') as mock_cancel_buttons:
        await handle_bot_removed_from_channel(app, channel_id)

    mock_cancel_buttons.assert_awaited_once_with(channel_id)

    configs = hutbot.state.channel_config[channel_id]
    assert configs["default"]["enabled"] is False
    assert configs["default"]["disabled_reason"] == DISABLED_REASON_REMOVED
    assert configs["nightly"]["enabled"] is False
    assert configs["nightly"]["disabled_reason"] == DISABLED_REASON_REMOVED
    # A config a user had disabled keeps its (empty) reason.
    assert configs["off-by-hand"]["disabled_reason"] == ""
    # Other channels are untouched.
    assert hutbot.state.channel_config["C99999"]["default"]["enabled"] is True

    task.cancel.assert_called_once()
    other_task.cancel.assert_not_called()
    assert list(hutbot.state.scheduled_messages.keys()) == [("C99999", "2.2", "default")]
    assert hutbot.state._scheduled_replies_cache == {}
    mock_save.assert_called_once()
    mock_flush.assert_called_once()


@pytest.mark.asyncio
async def test_handle_bot_removed_without_configs_saves_nothing():
    app = AsyncMock()
    with patch('hutbot.persistence.save_configuration') as mock_save, \
         patch('hutbot.persistence.flush_replies_cache') as mock_flush:
        await handle_bot_removed_from_channel(app, "C-unknown")
    assert "C-unknown" not in hutbot.state.channel_config
    mock_save.assert_not_called()
    mock_flush.assert_not_called()


@pytest.mark.asyncio
async def test_handle_bot_added_reports_configs_disabled_by_removal():
    app = AsyncMock()
    channel_id = "C12345"
    hutbot.state.channel_config[channel_id] = {
        "default": {**DEFAULT_CONFIG.copy(), "enabled": False, "disabled_reason": DISABLED_REASON_REMOVED},
        "nightly": {**DEFAULT_CONFIG.copy(), "enabled": False, "disabled_reason": DISABLED_REASON_REMOVED},
        "off-by-hand": {**DEFAULT_CONFIG.copy(), "enabled": False},
        "running": {**DEFAULT_CONFIG.copy(), "enabled": True},
    }

    with patch('hutbot.messaging._post_message') as mock_post:
        await handle_bot_added_to_channel(app, channel_id)

    mock_post.assert_called_once()
    text = mock_post.call_args.args[2]
    assert "`default`, `nightly`" in text
    assert "off-by-hand" not in text
    # The spelling has to be one a command actually accepts, or the hint sends people
    # into the help nudge instead of re-enabling anything.
    assert f"{hutbot.state.slash_command} [config] config enable" in text
    assert matches_a_command("config enable")
    # Nothing is re-enabled automatically.
    assert hutbot.state.channel_config[channel_id]["default"]["enabled"] is False


@pytest.mark.asyncio
async def test_handle_bot_added_stays_silent_without_auto_disabled_configs():
    app = AsyncMock()
    hutbot.state.channel_config["C12345"] = {"off-by-hand": {**DEFAULT_CONFIG.copy(), "enabled": False}}
    with patch('hutbot.messaging._post_message') as mock_post:
        await handle_bot_added_to_channel(app, "C12345")
    mock_post.assert_not_called()


def test_is_bot_membership_event():
    hutbot.state.bot_user_id = "UBOT"
    assert is_bot_membership_event({"user": "UBOT", "channel": "C1"}) is True
    assert is_bot_membership_event({"user": "U1", "channel": "C1"}) is False
    hutbot.state.bot_user_id = None
    assert is_bot_membership_event({"user": "UBOT"}) is False


@pytest.mark.asyncio
async def test_membership_handlers_only_react_to_the_bot():
    app = MagicMock()
    handlers = {}

    def event_decorator(name):
        def register(fn):
            handlers[name] = fn
            return fn
        return register

    app.event = MagicMock(side_effect=event_decorator)
    register_app_handlers(app)
    assert "member_left_channel" in handlers and "member_joined_channel" in handlers

    hutbot.state.bot_user_id = "UBOT"
    with patch('hutbot.routing.handle_bot_removed_from_channel') as mock_removed, \
         patch('hutbot.routing.handle_bot_added_to_channel') as mock_added:
        await handlers["member_left_channel"]({"event": {"user": "U1", "channel": "C1"}}, None)
        await handlers["member_joined_channel"]({"event": {"user": "U1", "channel": "C1"}}, None)
        mock_removed.assert_not_called()
        mock_added.assert_not_called()

        await handlers["member_left_channel"]({"event": {"user": "UBOT", "channel": "C1"}}, None)
        await handlers["member_joined_channel"]({"event": {"user": "UBOT", "channel": "C2"}}, None)
        mock_removed.assert_called_once_with(app, "C1")
        mock_added.assert_called_once_with(app, "C2")


def _captured_listeners():
    """Every listener `register_app_handlers` registers, by the pattern it listens on."""
    app = MagicMock()
    captured = {"event": {}, "action": [], "view": [], "options": [], "command": []}

    def capture(bucket):
        def decorator(pattern):
            def register(fn):
                if isinstance(captured[bucket], dict):
                    captured[bucket][pattern] = fn
                else:
                    captured[bucket].append((pattern, fn))
                return fn
            return register
        return decorator

    app.event = MagicMock(side_effect=capture("event"))
    app.action = MagicMock(side_effect=capture("action"))
    app.view = MagicMock(side_effect=capture("view"))
    app.options = MagicMock(side_effect=capture("options"))
    app.command = MagicMock(side_effect=capture("command"))
    register_app_handlers(app)
    return app, captured


def test_the_config_ui_registers_a_home_tab_and_all_three_interaction_kinds():
    _, captured = _captured_listeners()
    assert "app_home_opened" in captured["event"]
    assert len(captured["action"]) == 2       # message buttons, and the config UI
    assert len(captured["view"]) == 1         # view_submission only; no view_closed needed
    assert len(captured["options"]) == 1      # the team typeahead


@pytest.mark.parametrize("bucket,action_id,expected", [
    ("action", "hutbot_cfg:open:trigger", True),
    ("action", "hutbot_btn:0", False),
    # A modal callback_id must not be caught by the action listener: `hutbot_cfg_view` has no
    # `:` right after the word, which is what keeps the two namespaces apart.
    ("action", "hutbot_cfg_view:hub", False),
    ("view", "hutbot_cfg_view:section", True),
    ("view", "hutbot_cfg:open:trigger", False),
    ("options", "hutbot_cfg:options:teams", True),
])
def test_the_config_ui_patterns_match_only_their_own_ids(bucket, action_id, expected):
    _, captured = _captured_listeners()
    # The action bucket also holds the message-button listener, so pick the config UI's own.
    pattern = [pattern for pattern, _ in captured[bucket]
               if pattern.pattern.startswith("^hutbot_cfg")][0]
    assert bool(pattern.search(action_id)) is expected


def test_the_message_button_listener_does_not_catch_a_config_ui_action():
    # The reverse direction of the same collision: a config UI id caught here would run a
    # rule instead of opening a form.
    _, captured = _captured_listeners()
    button_pattern = [pattern for pattern, fn in captured["action"]
                      if pattern.pattern.startswith("^hutbot_btn")][0]
    assert button_pattern.search("hutbot_cfg:open:trigger") is None
    assert button_pattern.search("hutbot_btn:0") is not None


@pytest.mark.asyncio
async def test_the_home_tab_listener_passes_the_event_through():
    app, captured = _captured_listeners()
    with patch('hutbot.routing.apphome.handle_app_home_opened', new=AsyncMock()) as opened:
        await captured["event"]["app_home_opened"]({"event": {"tab": "home", "user": "U1"}}, None)
    assert opened.await_args.args[1] == {"tab": "home", "user": "U1"}


@pytest.mark.asyncio
async def test_the_config_ui_action_listener_acks_before_it_works():
    app, captured = _captured_listeners()
    pattern, listener = [(pattern, fn) for pattern, fn in captured["action"]
                         if pattern.pattern.startswith("^hutbot_cfg")][0]
    ack = AsyncMock()
    action = {"action_id": "hutbot_cfg:refresh"}
    with patch('hutbot.routing.apphome.handle_action', new=AsyncMock()) as handled:
        await listener(ack, {"user": {"id": "U1"}}, action, None)
    ack.assert_awaited_once()
    assert handled.await_args.args[2] is action


@pytest.mark.asyncio
async def test_a_submission_gets_the_raw_ack_because_its_answer_is_the_ack():
    app, captured = _captured_listeners()
    _, listener = captured["view"][0]
    ack = AsyncMock()
    with patch('hutbot.routing.apphome.handle_view_submission', new=AsyncMock()) as handled:
        await listener(ack, {"view": {"callback_id": "hutbot_cfg_view:section"}}, None)
    ack.assert_not_awaited()
    assert handled.await_args.args[1] is ack


@pytest.mark.asyncio
async def test_route_message_treats_an_app_bot_user_as_a_bot():
    import hutbot
    app = AsyncMock()
    channel = Channel(id="C12345", name="davetest", configs={"default": DEFAULT_CONFIG.copy()})
    # An app posting through its bot user sends `user` *and* `bot_id`, and users.info
    # reports is_bot — none of which used to count as "a bot wrote this".
    bot_user = User(id="UBOT000001", name="pager", real_name="Pager", team=TEAM_UNKNOWN, is_bot=True)
    event = {
        "type": "message", "text": "mr-merged m3-helmfile", "ts": "1786709950.634419",
        "user": bot_user.id, "bot_id": "B0A9NGY2U5B", "app_id": "A0A9",
        "channel": channel.id, "channel_type": "channel",
    }

    with patch('hutbot.slackcache.get_channel_by_id', new=AsyncMock(return_value=channel)), \
         patch('hutbot.slackcache.get_user_by_id', new=AsyncMock(return_value=bot_user)), \
         patch('hutbot.datetimefmt.is_work_day', return_value=True), \
         patch('hutbot.persistence.flush_replies_cache', new=AsyncMock()), \
         patch('hutbot.scheduling.schedule_reply') as mock_schedule_reply:
        hutbot.state.scheduled_messages.clear()
        hutbot.state._scheduled_replies_cache.clear()
        await route_message(app, OPSGENIE_TOKENS, event)

    mock_schedule_reply.assert_not_called()

    # With include_bots the same message is handled.
    channel.configs["default"]["include_bots"] = True
    with patch('hutbot.slackcache.get_channel_by_id', new=AsyncMock(return_value=channel)), \
         patch('hutbot.slackcache.get_user_by_id', new=AsyncMock(return_value=bot_user)), \
         patch('hutbot.datetimefmt.is_work_day', return_value=True), \
         patch('hutbot.persistence.flush_replies_cache', new=AsyncMock()), \
         patch('hutbot.scheduling.schedule_reply') as mock_schedule_reply:
        await route_message(app, OPSGENIE_TOKENS, event)

    mock_schedule_reply.assert_called_once()
    for scheduled in list(hutbot.state.scheduled_messages.values()):
        scheduled.task.cancel()


@pytest.mark.asyncio
async def test_route_message_treats_a_bot_user_without_bot_id_as_a_bot():
    import hutbot
    app = AsyncMock()
    channel = Channel(id="C12345", name="davetest", configs={"default": DEFAULT_CONFIG.copy()})
    bot_user = User(id="UBOTUSER", name="somebot", real_name="Some Bot", team=TEAM_UNKNOWN, is_bot=True)
    event = {"type": "message", "text": "beep", "ts": "1234.1", "user": bot_user.id,
             "channel": channel.id, "channel_type": "channel"}

    with patch('hutbot.slackcache.get_channel_by_id', new=AsyncMock(return_value=channel)), \
         patch('hutbot.slackcache.get_user_by_id', new=AsyncMock(return_value=bot_user)), \
         patch('hutbot.datetimefmt.is_work_day', return_value=True), \
         patch('hutbot.persistence.flush_replies_cache', new=AsyncMock()), \
         patch('hutbot.scheduling.schedule_reply') as mock_schedule_reply:
        hutbot.state.scheduled_messages.clear()
        await route_message(app, OPSGENIE_TOKENS, event)

    mock_schedule_reply.assert_not_called()


def test_build_user_marks_bots_and_skips_employee_mapping():
    import hutbot
    employees = {"d.miller": {"fullname": "David Miller", "group": "Platform"}}

    with patch('hutbot.slackcache.log_warning') as mock_log_warning:
        _, bot = hutbot.slackcache.build_user(
            {"id": "UBOT000001", "name": "pager", "is_bot": True, "real_name": "Pager"}, employees, {})
        _, slackbot = hutbot.slackcache.build_user({"id": "USLACKBOT", "name": "slackbot"}, employees, {})
        # Slack's own system user: the API does not flag it as a bot, and it is nobody's
        # employee record either.
        _, slack = hutbot.slackcache.build_user(
            {"id": "USLACK", "name": "slack", "is_bot": False, "is_app_user": False}, employees, {})
        _, human = hutbot.slackcache.build_user(
            {"id": "U1", "name": "nobody", "real_name": "No Body"}, employees, {})

    assert bot.is_bot is True and bot.team == TEAM_UNKNOWN
    assert slackbot.is_bot is True
    assert slack.is_bot is True and slack.team == TEAM_UNKNOWN
    assert human.is_bot is False
    # Only the human is worth an employee-mapping warning.
    assert mock_log_warning.call_count == 1
    assert "@nobody" in mock_log_warning.call_args.args[0]


def test_build_user_ignores_users_mapped_to_the_ignore_sentinel():
    import hutbot
    employees = {"jwiese": {"fullname": "Jan-Lukas Wiese", "group": "Platform"}}
    mappings = {"ks-bereitschaft": "-", "l.wiese": "jwiese"}

    with patch('hutbot.slackcache.log_warning') as mock_log_warning:
        _, ignored = hutbot.slackcache.build_user(
            {"id": "U4R8WESSC", "name": "ks-bereitschaft", "is_bot": False}, employees, mappings)
        _, mapped = hutbot.slackcache.build_user(
            {"id": "U2", "name": "l.wiese", "real_name": "Jan-Lukas Wiese"}, employees, mappings)
        _, unmapped = hutbot.slackcache.build_user(
            {"id": "U3", "name": "e.binek", "real_name": "Eva Binek"}, employees, mappings)

    # The sentinel is not a name: the user keeps their own, so `get_user_by_name` still finds them.
    assert ignored.name == "ks-bereitschaft"
    assert ignored.team == TEAM_UNKNOWN
    assert mapped.name == "jwiese" and mapped.team == "Platform"
    # Only the unmapped, unignored user is worth a warning.
    assert mock_log_warning.call_count == 1
    assert "@e.binek" in mock_log_warning.call_args.args[0]
    assert unmapped.team == TEAM_UNKNOWN


# ----- Where a log line came from (see `logutil.log_origin`) -----

def test_a_message_event_is_described_by_the_ids_it_carries():
    event = {"channel": "C1", "bot_id": "B08BSKV9CMB", "ts": "1756.1", "subtype": "bot_message"}

    # No name yet: what the handler has before the channel has been looked up.
    assert describe_message_event(event) == "message 1756.1 in C1 from B08BSKV9CMB, subtype bot_message"
    assert describe_message_event(event, "general") == "message 1756.1 in #general from B08BSKV9CMB, subtype bot_message"
    # A human sender is named by its own id, and a message without either says so.
    assert describe_message_event({"channel": "C1", "user": "U1", "ts": "1756.1"}) == "message 1756.1 in C1 from U1"
    assert describe_message_event({}) == "message in unknown channel from unknown sender"


@pytest.mark.asyncio
async def test_an_error_while_routing_a_message_says_which_message(capsys):
    app = MagicMock()
    channel = Channel(id="C1", name="general", configs={})
    # A bot's reply in a thread: the bot id is looked up, and `users.info` does not know it.
    event = {"channel": "C1", "bot_id": "B08BSKV9CMB", "ts": "1756.2", "thread_ts": "1756.1",
             "text": "hi", "channel_type": "channel"}
    handlers = {}

    def event_decorator(name):
        def register(fn):
            handlers[name] = fn
            return fn
        return register

    def failing_lookup(_app, user_id, *_args, **_kwargs):
        # What a `Bxxxx` id does to `users.info`: the id is not a user, so nothing comes back.
        logutil.log_error(f"Failed to fetch user `{user_id}`:", ValueError("user_not_found"))
        return User(id=user_id, name=user_id, real_name="", team=TEAM_UNKNOWN)

    app.event = MagicMock(side_effect=event_decorator)
    register_app_handlers(app)

    with patch('hutbot.slackcache.get_channel_by_id', new=AsyncMock(return_value=channel)), \
         patch('hutbot.slackcache.get_user_by_id', new=AsyncMock(side_effect=failing_lookup)):
        await handlers["message"]({"event": event}, None)

    # The channel name is in it because `route_message` sharpens the origin once it knows it.
    assert "ERROR [message 1756.2 in #general from B08BSKV9CMB]: Failed to fetch user `B08BSKV9CMB`:" \
        in capsys.readouterr().err


@pytest.mark.asyncio
async def test_an_error_while_handling_a_reaction_says_which_reaction(capsys):
    app = MagicMock()
    channel = Channel(id="C1", name="general", configs={})
    event = {"user": "U1", "reaction": "eyes", "item": {"channel": "C1", "ts": "1756.1"}}
    handlers = {}

    def event_decorator(name):
        def register(fn):
            handlers[name] = fn
            return fn
        return register

    def failing_lookup(_app, user_id, *_args, **_kwargs):
        logutil.log_error(f"Failed to fetch user `{user_id}`:", ValueError("user_not_found"))
        return User(id=user_id, name=user_id, real_name="", team=TEAM_UNKNOWN)

    app.event = MagicMock(side_effect=event_decorator)
    register_app_handlers(app)

    with patch('hutbot.slackcache.get_channel_by_id', new=AsyncMock(return_value=channel)), \
         patch('hutbot.slackcache.get_user_by_id', new=AsyncMock(side_effect=failing_lookup)):
        await handlers["reaction_added"]({"event": event}, None)

    assert "ERROR [reaction :eyes: on message 1756.1 in #general from U1]: Failed to fetch user `U1`:" \
        in capsys.readouterr().err


@pytest.mark.asyncio
async def test_an_error_while_handling_a_config_ui_action_says_which_interaction(capsys):
    app, captured = _captured_listeners()
    app.client = AsyncMock()
    app.client.views_open = AsyncMock(side_effect=SlackApiError("no", {"error": "expired_trigger_id"}))
    hutbot.state.channel_config["C1"] = {"default": dict(DEFAULT_CONFIG)}
    _, listener = [(pattern, fn) for pattern, fn in captured["action"]
                   if pattern.pattern.startswith("^hutbot_cfg")][0]
    action = {"action_id": "hutbot_cfg:pick_rule",
              "value": hutbot.apphome.fields.encode_meta("C1")}

    with patch('hutbot.access.command_refusal', new=AsyncMock(return_value="")), \
         patch('hutbot.slackcache.is_user_in_channel', new=AsyncMock(return_value=True)):
        await listener(AsyncMock(), {"user": {"id": "U1"}, "trigger_id": "T1"}, action, None)

    assert "ERROR [config UI hutbot_cfg:pick_rule on C1 from U1]: " \
        "Could not open a configuration modal:" in capsys.readouterr().err


@pytest.mark.asyncio
async def test_a_refused_config_ui_action_says_who_was_refused(capsys):
    # A modal, and the ephemeral `show config` its button sits on, outlive the membership they
    # were opened with — so this warning is one an operator actually sees.
    app, captured = _captured_listeners()
    app.client = AsyncMock()
    _, listener = [(pattern, fn) for pattern, fn in captured["action"]
                   if pattern.pattern.startswith("^hutbot_cfg")][0]
    action = {"action_id": "hutbot_cfg:open:trigger",
              "value": hutbot.apphome.fields.encode_meta("C1", "nightly")}

    with patch('hutbot.slackcache.is_user_in_channel', new=AsyncMock(return_value=False)):
        await listener(AsyncMock(), {"user": {"id": "U9"}, "trigger_id": "T1"}, action, None)

    assert "WARN [config UI hutbot_cfg:open:trigger on rule 'nightly' in C1 from U9]:" \
        in capsys.readouterr().err


@pytest.mark.asyncio
async def test_an_error_while_publishing_the_home_tab_says_whose_it_was(capsys):
    app, captured = _captured_listeners()
    app.client = AsyncMock()
    app.client.views_publish = AsyncMock(side_effect=SlackApiError("no", {"error": "internal_error"}))

    with patch('hutbot.access.command_refusal', new=AsyncMock(return_value="")), \
         patch('hutbot.slackcache.get_user_by_id',
               new=AsyncMock(return_value=User(id="U1", name="someuser", real_name="X",
                                               team=TEAM_UNKNOWN))):
        await captured["event"]["app_home_opened"]({"event": {"tab": "home", "user": "U1"}}, None)

    assert "ERROR [App Home home opened by U1]: Could not publish the App Home tab:" \
        in capsys.readouterr().err
