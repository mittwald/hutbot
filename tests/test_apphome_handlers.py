"""The Slack side of the config UI: authorization, what gets written, and what is acked."""

from tests._common import *

import copy

from hutbot.constants import TRIGGER_MESSAGE
from hutbot.apphome import handlers, views, fields
from hutbot.apphome.fields import block_id


CHANNEL = "C12345"
USER = "U1"
TEAM = "T0HOME"


@pytest.fixture(autouse=True)
def _full_member():
    """Every user is a full member of the bot's workspace unless a test says otherwise."""
    hutbot.state.bot_team_id = TEAM
    with patch('hutbot.access._fetch_account',
               new=AsyncMock(side_effect=lambda app, user_id: {"id": user_id, "team_id": TEAM})):
        yield


def _app():
    app = AsyncMock()
    app.client = AsyncMock()
    return app


def _seed(configs=None):
    _seed_user_caches()
    hutbot.state.channel_config[CHANNEL] = configs if configs is not None else {
        "default": copy.deepcopy(DEFAULT_CONFIG)}
    return hutbot.state.channel_config[CHANNEL]


@contextlib.contextmanager
def _slack(member=True):
    """Every Slack lookup the handlers make, answered from memory."""
    with patch('hutbot.slackcache.is_user_in_channel', new=AsyncMock(return_value=member)), \
         patch('hutbot.slackcache.get_channel_name', new=AsyncMock(return_value="general")), \
         patch('hutbot.slackcache.is_configurable_channel', new=AsyncMock(return_value=True)), \
         patch('hutbot.slackcache.get_user_by_id',
               new=AsyncMock(return_value=User(id=USER, name="someuser", real_name="X",
                                               team="Platform"))), \
         patch('hutbot.persistence.save_configuration', new=AsyncMock()):
        yield


def _body(view_meta="", view_id="V1", values=None, callback_id="", view_type="modal"):
    """An interaction from inside the open modal."""
    view = {"id": view_id, "type": view_type, "private_metadata": view_meta,
            "state": {"values": values or {}}}
    if callback_id:
        view["callback_id"] = f"hutbot_cfg_view:{callback_id}"
    body = {"user": {"id": USER}, "trigger_id": "T1"}
    if view_id or view_meta or values or callback_id:
        body["view"] = view
    return body


def _home_body(channel_id=CHANNEL):
    """An interaction from the Home tab, which carries a view of its own — the tab."""
    return {"user": {"id": USER}, "trigger_id": "T1",
            "view": {"id": "VHOME", "type": "home",
                     "private_metadata": fields.encode_meta(channel_id),
                     "state": {"values": {}}}}


def _action(action_id, value=None, selected=None):
    action = {"action_id": action_id}
    if value is not None:
        action["value"] = value
    if selected is not None:
        action["selected_option"] = {"value": selected}
    return action


def _element(field, payload):
    return {block_id(field): {f"hutbot_cfg:field:{field}": payload}}


def _plain(text):
    return {"type": "plain_text_input", "value": text}


def _option(value):
    return {"type": "static_select", "selected_option": {"value": value}}


def _published(app):
    return app.client.views_publish.await_args.kwargs["view"]


# --- the Home tab ---------------------------------------------------------------------

@pytest.mark.asyncio
async def test_opening_the_home_tab_publishes_it():
    app = _app()
    _seed()
    with _slack():
        await handlers.handle_app_home_opened(app, {"tab": "home", "user": USER})
    view = _published(app)
    assert view["type"] == "home"
    assert hutbot.state.home_tab_channel[USER] == CHANNEL


@pytest.mark.asyncio
async def test_the_messages_tab_publishes_nothing():
    app = _app()
    _seed()
    with _slack():
        await handlers.handle_app_home_opened(app, {"tab": "messages", "user": USER})
    app.client.views_publish.assert_not_awaited()


@pytest.mark.asyncio
async def test_the_home_tab_remembers_the_channel_across_a_restart_from_its_own_metadata():
    app = _app()
    _seed()
    hutbot.state.channel_config["C99999"] = {"other": copy.deepcopy(DEFAULT_CONFIG)}
    with _slack():
        await handlers.handle_app_home_opened(app, {
            "tab": "home", "user": USER,
            "view": {"private_metadata": fields.encode_meta("C99999")}})
    assert hutbot.state.home_tab_channel[USER] == "C99999"


@pytest.mark.asyncio
async def test_a_remembered_channel_the_user_left_falls_back_to_one_they_are_in():
    app = _app()
    _seed()
    hutbot.state.home_tab_channel[USER] = "C_GONE"
    with _slack():
        await handlers.handle_app_home_opened(app, {"tab": "home", "user": USER})
    assert hutbot.state.home_tab_channel[USER] == CHANNEL


@pytest.mark.asyncio
async def test_picking_another_channel_republishes_for_it():
    app = _app()
    _seed()
    hutbot.state.channel_config["C99999"] = {"other": copy.deepcopy(DEFAULT_CONFIG)}
    with _slack():
        await handlers.handle_action(app, _body(fields.encode_meta(CHANNEL)),
                                     _action("hutbot_cfg:channel", selected="C99999"))
    assert hutbot.state.home_tab_channel[USER] == "C99999"
    assert "<#C99999>" in json.dumps(_published(app))


@pytest.mark.asyncio
async def test_browsing_the_home_tab_never_adds_a_channel_to_the_stored_config():
    # `slackcache.get_channel_by_id` inserts an empty entry for any channel it is asked
    # about, and `save_configuration` writes the whole tree — so a publish must not use it.
    app = _app()
    _seed()
    with _slack():
        await handlers.handle_app_home_opened(app, {"tab": "home", "user": USER})
        await handlers.handle_action(app, _body(fields.encode_meta(CHANNEL)),
                                     _action("hutbot_cfg:channel", selected="C_UNKNOWN"))
    assert set(hutbot.state.channel_config) == {CHANNEL}


@pytest.mark.asyncio
async def test_a_user_with_no_configured_channels_gets_an_empty_tab_rather_than_an_error():
    app = _app()
    _seed_user_caches()
    with _slack():
        await handlers.handle_app_home_opened(app, {"tab": "home", "user": USER})
    assert _published(app)["type"] == "home"
    assert hutbot.state.home_tab_channel[USER] == ""


@pytest.mark.asyncio
async def test_a_slack_app_without_the_home_tab_enabled_is_logged_once_not_retried():
    app = _app()
    _seed()
    app.client.views_publish.side_effect = SlackApiError("no", {"error": "app_home_disabled"})
    with _slack(), patch('hutbot.apphome.handlers.log_warning') as warned:
        await handlers.handle_app_home_opened(app, {"tab": "home", "user": USER})
    assert app.client.views_publish.await_count == 1
    assert "App Home" in warned.call_args.args[0]


# --- authorization --------------------------------------------------------------------

@pytest.mark.asyncio
async def test_the_edit_button_opens_the_picker_for_a_member():
    app = _app()
    _seed()
    with _slack():
        await handlers.handle_action(app, _body(view_id=""),
                                     _action("hutbot_cfg:pick_rule",
                                             value=fields.encode_meta(CHANNEL)))
    assert app.client.views_open.await_args.kwargs["view"]["title"]["text"] == "Pick a rule"


@pytest.mark.asyncio
async def test_a_non_member_opens_nothing_and_writes_nothing():
    # A modal, and the ephemeral `show config` its button sits on, both outlive the
    # membership they were created with.
    app = _app()
    _seed()
    with _slack(member=False):
        await handlers.handle_action(app, _body(view_id=""),
                                     _action("hutbot_cfg:pick_rule",
                                             value=fields.encode_meta(CHANNEL)))
    app.client.views_open.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_submission_from_someone_who_left_the_channel_is_refused():
    app = _app()
    _seed()
    ack = AsyncMock()
    with _slack(member=False):
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "trigger"), callback_id=views.VIEW_SECTION,
            values=_element("trigger", _option(TRIGGER_MESSAGE))))
    assert ack.await_args.kwargs["response_action"] == "update"
    assert hutbot.state.channel_config[CHANNEL]["default"]["trigger"] == TRIGGER_MESSAGE


# --- section submissions --------------------------------------------------------------

@pytest.mark.asyncio
async def test_a_section_save_writes_minutes_as_seconds():
    app = _app()
    configs = _seed()
    ack = AsyncMock()
    values = {**_element("trigger", _option(TRIGGER_MESSAGE)),
              **_element("wait_time", _plain("45"))}
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "trigger"),
            callback_id=views.VIEW_SECTION, values=values))
    assert configs["default"]["wait_time"] == 2700
    assert ack.await_args.kwargs["response_action"] == "update"


@pytest.mark.asyncio
async def test_a_section_save_leaves_the_fields_it_does_not_show_alone():
    app = _app()
    configs = _seed()
    configs["default"]["reply_message"] = "Still here?"
    ack = AsyncMock()
    values = {**_element("trigger", _option(TRIGGER_CRON)),
              **_element("cron", _plain("0 9 * * 1-5"))}
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "trigger"),
            callback_id=views.VIEW_SECTION, values=values))
    assert configs["default"]["cron"] == "0 9 * * 1-5"
    assert configs["default"]["reply_message"] == "Still here?"
    # Not shown by the cron form, so it keeps what it had rather than being blanked.
    assert configs["default"]["wait_time"] == DEFAULT_CONFIG["wait_time"]


@pytest.mark.asyncio
async def test_a_section_save_keeps_the_config_object_the_scheduler_holds():
    # A queued reminder and a pending buttoned message hold this dict by identity; replacing
    # it would leave work in flight editing an object nothing else can see.
    app = _app()
    configs = _seed()
    original = configs["default"]
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "trigger"),
            callback_id=views.VIEW_SECTION,
            values={**_element("trigger", _option(TRIGGER_MESSAGE)),
                    **_element("wait_time", _plain("45"))}))
    assert hutbot.state.channel_config[CHANNEL]["default"] is original


@pytest.mark.asyncio
async def test_a_refused_section_save_acks_errors_and_writes_nothing():
    app = _app()
    configs = _seed()
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "trigger"),
            callback_id=views.VIEW_SECTION,
            values={**_element("trigger", _option(TRIGGER_CRON)),
                    **_element("cron", _plain("not a cron"))}))
    assert ack.await_args.kwargs["response_action"] == "errors"
    assert block_id("cron") in ack.await_args.kwargs["errors"]
    assert configs["default"]["cron"] == ""


@pytest.mark.asyncio
async def test_an_error_about_another_section_is_still_shown_rather_than_saving_nothing():
    app = _app()
    configs = _seed({"default": {**copy.deepcopy(DEFAULT_CONFIG),
                                 "buttons": [{"label": "Ack", "action": "ack", "value": ""}],
                                 "escalation_timeout": 900, "escalation_kind": "button",
                                 "escalation_target": "Gone"}})
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "trigger"),
            callback_id=views.VIEW_SECTION,
            values={**_element("trigger", _option(TRIGGER_MESSAGE)),
                    **_element("wait_time", _plain("45"))}))
    assert ack.await_args.kwargs["response_action"] == "errors"
    folded = " ".join(ack.await_args.kwargs["errors"].values())
    assert "Escalation target" in folded
    assert configs["default"]["wait_time"] == DEFAULT_CONFIG["wait_time"]


@pytest.mark.asyncio
async def test_saving_a_section_of_a_rule_that_vanished_says_so():
    app = _app()
    _seed({})
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "gone", "trigger"),
            callback_id=views.VIEW_SECTION,
            values=_element("trigger", _option(TRIGGER_MESSAGE))))
    folded = " ".join(ack.await_args.kwargs["errors"].values())
    assert "no longer exists" in folded


@pytest.mark.asyncio
async def test_a_calendar_feed_url_survives_a_save_of_another_section():
    app = _app()
    secret = "https://cal.example.com/SECRETTOKEN/rota.ics"
    configs = _seed({"default": {**copy.deepcopy(DEFAULT_CONFIG), "calendar_url": secret}})
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "trigger"),
            callback_id=views.VIEW_SECTION,
            values={**_element("trigger", _option(TRIGGER_MESSAGE)),
                    **_element("wait_time", _plain("45"))}))
    assert configs["default"]["calendar_url"] == secret


@pytest.mark.asyncio
async def test_the_calendar_form_shows_the_feed_shortened_once_and_saves_it_unchanged():
    # The form is built from `ui_snapshot_configs`, which has already shortened the URL; what it
    # shows has to be exactly what the backend reads back as "unchanged".
    app = _app()
    secret = "https://cal.example.com/SECRETTOKEN/rota.ics"
    configs = _seed({"default": {**copy.deepcopy(DEFAULT_CONFIG), "calendar_url": secret}})
    with _slack():
        await handlers.handle_action(app, _body(view_meta=fields.encode_meta(CHANNEL, "default")),
                                     _action("hutbot_cfg:open:calendar",
                                             value=fields.encode_meta(CHANNEL, "default")))
    view = app.client.views_push.await_args.kwargs["view"]
    shown = [block["element"] for block in view["blocks"]
             if fields.field_of(block.get("block_id", "")) == "calendar_url"][0]["initial_value"]
    assert shown == "cal.example.com/…"

    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "calendar"), callback_id=views.VIEW_SECTION,
            values={**_element("calendar_builtin", _option(fields.NO_OPTION_VALUE)),
                    **_element("calendar_url", _plain(shown))}))
    assert ack.await_args.kwargs.get("response_action") != "errors"
    assert configs["default"]["calendar_url"] == secret


@pytest.mark.asyncio
async def test_the_work_hours_pair_is_written_from_two_pickers():
    app = _app()
    configs = _seed()
    ack = AsyncMock()
    values = {**_element("hours", {"type": "timepicker", "selected_time": "09:00"}),
              **_element(fields.BLOCK_HOURS_END, {"type": "timepicker", "selected_time": "17:00"}),
              **_element(fields.BLOCK_TEAM_MODE, _option(fields.TEAM_MODE_ALL))}
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "filters"),
            callback_id=views.VIEW_SECTION, values=values))
    assert configs["default"]["hours"] == ["09:00", "17:00"]


@pytest.mark.asyncio
async def test_one_team_control_writes_the_exclusive_list_it_meant():
    app = _app()
    configs = _seed()
    ack = AsyncMock()
    values = {**_element(fields.BLOCK_TEAM_MODE, _option(fields.TEAM_MODE_EXCEPT)),
              **{block_id("included_teams"): {"hutbot_cfg:options:teams": {
                  "type": "multi_external_select",
                  "selected_options": [{"value": "Platform"}]}}}}
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "filters"),
            callback_id=views.VIEW_SECTION, values=values))
    assert configs["default"]["excluded_teams"] == ["Platform"]
    assert configs["default"]["included_teams"] == []


# --- the enable toggle ----------------------------------------------------------------

@pytest.mark.asyncio
async def test_the_toggle_disables_a_rule():
    app = _app()
    configs = _seed()
    with _slack():
        await handlers.handle_action(app, _body(), _action(
            "hutbot_cfg:toggle_enabled", value=fields.encode_meta(CHANNEL, "default")))
    assert configs["default"]["enabled"] is False


@pytest.mark.asyncio
async def test_the_toggle_really_re_enables_a_rule_the_bot_disabled_itself():
    # `ui_apply_config` guards against a stale save undoing that automatic disable, and only
    # a payload carrying the marker counts as an explicit re-enable. The snapshot carries it.
    app = _app()
    configs = _seed({"default": {**copy.deepcopy(DEFAULT_CONFIG), "enabled": False,
                                 "disabled_reason": DISABLED_REASON_REMOVED}})
    with _slack():
        await handlers.handle_action(app, _body(), _action(
            "hutbot_cfg:toggle_enabled", value=fields.encode_meta(CHANNEL, "default")))
    assert configs["default"]["enabled"] is True
    assert configs["default"]["disabled_reason"] == ""


@pytest.mark.asyncio
async def test_saving_a_section_leaves_an_automatic_disable_standing():
    app = _app()
    configs = _seed({"default": {**copy.deepcopy(DEFAULT_CONFIG), "enabled": False,
                                 "disabled_reason": DISABLED_REASON_REMOVED}})
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "trigger"),
            callback_id=views.VIEW_SECTION,
            values={**_element("trigger", _option(TRIGGER_MESSAGE)),
                    **_element("wait_time", _plain("45"))}))
    assert configs["default"]["enabled"] is False
    assert configs["default"]["disabled_reason"] == DISABLED_REASON_REMOVED


# --- rows -----------------------------------------------------------------------------

def _condition_values(variable="message", operator="contains", value="deploy"):
    return {**_element("variable", _option(variable)),
            **_element("operator", _option(operator)),
            **_element("value", _plain(value)),
            **_element("case_sensitive", {"type": "checkboxes", "selected_options": []})}


@pytest.mark.asyncio
async def test_adding_a_condition_appends_it():
    app = _app()
    configs = _seed()
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "conditions", 0),
            callback_id=views.VIEW_CONDITION_ROW, values=_condition_values()))
    assert configs["default"]["conditions"] == [
        {"variable": "message", "operator": "contains", "value": "deploy",
         "case_sensitive": False}]
    assert ack.await_args.kwargs["view"]["title"]["text"] == "Conditions"


@pytest.mark.asyncio
async def test_editing_one_condition_leaves_the_others_alone():
    app = _app()
    rows = [{"variable": "message", "operator": "contains", "value": f"v{i}",
             "case_sensitive": False} for i in range(3)]
    configs = _seed({"default": {**copy.deepcopy(DEFAULT_CONFIG), "conditions": rows}})
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "conditions", 1),
            callback_id=views.VIEW_CONDITION_ROW, values=_condition_values(value="changed")))
    assert [row["value"] for row in configs["default"]["conditions"]] == ["v0", "changed", "v2"]


@pytest.mark.asyncio
async def test_a_refused_row_edit_lands_on_the_rows_own_block_and_writes_nothing():
    app = _app()
    rows = [{"variable": "message", "operator": "contains", "value": "v0",
             "case_sensitive": False}]
    configs = _seed({"default": {**copy.deepcopy(DEFAULT_CONFIG), "conditions": rows}})
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "conditions", 0),
            callback_id=views.VIEW_CONDITION_ROW,
            values=_condition_values(operator="regex", value="(unclosed")))
    assert ack.await_args.kwargs["response_action"] == "errors"
    assert block_id("value") in ack.await_args.kwargs["errors"]
    assert configs["default"]["conditions"] == rows


@pytest.mark.asyncio
async def test_deleting_a_condition_removes_only_that_row():
    app = _app()
    rows = [{"variable": "message", "operator": "contains", "value": f"v{i}",
             "case_sensitive": False} for i in range(3)]
    configs = _seed({"default": {**copy.deepcopy(DEFAULT_CONFIG), "conditions": rows}})
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "conditions")),
            _action("hutbot_cfg:row:conditions:menu:1", selected="delete:1"))
    asked = app.client.views_push.await_args.kwargs["view"]
    assert asked["callback_id"].endswith(views.VIEW_DELETE_ROW)
    assert [row["value"] for row in configs["default"]["conditions"]] == ["v0", "v1", "v2"]
    with _slack():
        await handlers.handle_view_submission(app, AsyncMock(), _body(
            asked["private_metadata"], callback_id=views.VIEW_DELETE_ROW))
    assert [row["value"] for row in configs["default"]["conditions"]] == ["v0", "v2"]


@pytest.mark.asyncio
async def test_deleting_a_row_that_is_already_gone_says_so_instead_of_writing():
    app = _app()
    configs = _seed()
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "conditions")),
            _action("hutbot_cfg:row:conditions:menu:4", selected="delete:4"))
    assert configs["default"]["conditions"] == []
    assert app.client.views_push.await_args.kwargs["view"]["title"]["text"] == "Not deleted"


@pytest.mark.asyncio
async def test_editing_a_row_opens_its_form_without_writing():
    app = _app()
    rows = [{"variable": "message", "operator": "contains", "value": "v0",
             "case_sensitive": False}]
    configs = _seed({"default": {**copy.deepcopy(DEFAULT_CONFIG), "conditions": rows}})
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "conditions")),
            _action("hutbot_cfg:row:conditions:menu:0", selected="edit:0"))
    view = app.client.views_push.await_args.kwargs["view"]
    assert fields.decode_meta(view["private_metadata"])["row"] == 0
    assert configs["default"]["conditions"] == rows


@pytest.mark.asyncio
async def test_a_button_row_save_normalizes_its_rule_list():
    app = _app()
    configs = _seed({"default": copy.deepcopy(DEFAULT_CONFIG),
                     "oncall": copy.deepcopy(DEFAULT_CONFIG),
                     "backup": copy.deepcopy(DEFAULT_CONFIG)})
    ack = AsyncMock()
    values = {**_element("label", _plain("Escalate")),
              **_element("action", _option("config")),
              **_element("value", {"type": "multi_static_select",
                                   "selected_options": [{"value": "oncall"},
                                                        {"value": "backup"}]})}
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "buttons", 0),
            callback_id=views.VIEW_BUTTON_ROW, values=values))
    assert configs["default"]["buttons"] == [
        {"label": "Escalate", "action": "config", "value": "oncall, backup"}]


@pytest.mark.asyncio
async def test_a_delay_button_without_an_escalation_is_refused_on_its_own_block():
    app = _app()
    configs = _seed()
    ack = AsyncMock()
    values = {**_element("label", _plain("Later")),
              **_element("action", _option("delay")),
              **_element("value", {"type": "number_input", "value": "15"})}
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "buttons", 0),
            callback_id=views.VIEW_BUTTON_ROW, values=values))
    assert ack.await_args.kwargs["response_action"] == "errors"
    assert block_id("value") in ack.await_args.kwargs["errors"]
    assert configs["default"]["buttons"] == []


@pytest.mark.asyncio
async def test_the_condition_mode_applies_straight_from_the_list():
    app = _app()
    configs = _seed()
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "conditions")),
            _action("hutbot_cfg:field:conditions_mode", selected=CONDITION_MODE_ANY))
    assert configs["default"]["conditions_mode"] == CONDITION_MODE_ANY


# --- rule lifecycle -------------------------------------------------------------------

@pytest.mark.asyncio
async def test_creating_a_rule_goes_through_the_shared_backend():
    app = _app()
    configs = _seed()
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL), callback_id=views.VIEW_NEW_RULE,
            values=_element(fields.BLOCK_NAME, _plain("nightly"))))
    assert "nightly" in configs
    assert ack.await_args.kwargs["view"]["title"]["text"] == "Rule"


@pytest.mark.asyncio
async def test_a_reserved_rule_name_is_refused_on_the_name_field():
    app = _app()
    _seed()
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL), callback_id=views.VIEW_NEW_RULE,
            values=_element(fields.BLOCK_NAME, _plain("export"))))
    assert list(ack.await_args.kwargs["errors"]) == [block_id(fields.BLOCK_NAME)]


@pytest.mark.asyncio
async def test_renaming_a_rule_goes_through_the_shared_backend():
    app = _app()
    configs = _seed({"default": copy.deepcopy(DEFAULT_CONFIG),
                     "nightly": copy.deepcopy(DEFAULT_CONFIG)})
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "nightly"), callback_id=views.VIEW_RENAME_RULE,
            values=_element(fields.BLOCK_NAME, _plain("evening"))))
    assert "evening" in configs and "nightly" not in configs


@pytest.mark.asyncio
async def test_deleting_a_rule_goes_through_the_shared_backend():
    app = _app()
    configs = _seed({"default": copy.deepcopy(DEFAULT_CONFIG),
                     "nightly": copy.deepcopy(DEFAULT_CONFIG)})
    with _slack():
        await handlers.handle_action(app, _body(), _action(
            "hutbot_cfg:delete", value=fields.encode_meta(CHANNEL, "nightly")))
    assert "nightly" not in configs


@pytest.mark.asyncio
async def test_the_default_rule_cannot_be_deleted_even_if_the_action_is_forged():
    app = _app()
    configs = _seed()
    with _slack():
        await handlers.handle_action(app, _body(), _action(
            "hutbot_cfg:delete", value=fields.encode_meta(CHANNEL, "default")))
    assert "default" in configs
    assert app.client.views_update.await_args.kwargs["view"]["title"]["text"] == "Not deleted"


# --- redraw ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_changing_the_trigger_redraws_the_form_without_saving():
    app = _app()
    configs = _seed()
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "trigger"),
                       values=_element("trigger", _option(TRIGGER_CRON))),
            _action("hutbot_cfg:render:trigger"))
    view = app.client.views_update.await_args.kwargs["view"]
    assert "cron" in [fields.field_of(key) for key in views.view_block_ids(view)]
    assert configs["default"]["trigger"] == TRIGGER_MESSAGE


@pytest.mark.asyncio
async def test_a_redraw_keeps_what_was_already_typed_in_the_form():
    app = _app()
    _seed()
    values = {**_element("action", _option(ACTION_POST_CHANNEL)),
              **_element("reply_message", _plain("Typed but not saved")),
              **_element("action_target", {"type": "conversations_select",
                                          "selected_conversation": "C99999"})}
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "message"), values=values),
            _action("hutbot_cfg:render:action"))
    view = app.client.views_update.await_args.kwargs["view"]
    assert "Typed but not saved" in json.dumps(view)


# --- external select options ----------------------------------------------------------

@pytest.mark.asyncio
async def test_team_options_are_filtered_by_what_was_typed():
    app = _app()
    _seed_user_caches()
    ack = AsyncMock()
    await handlers.handle_options(app, ack, {"action_id": "hutbot_cfg:options:teams",
                                             "value": "plat", "user": {"id": USER}})
    assert [option["value"] for option in ack.await_args.kwargs["options"]] == ["Platform"]


@pytest.mark.asyncio
async def test_an_unknown_options_request_answers_with_nothing():
    ack = AsyncMock()
    await handlers.handle_options(_app(), ack, {"action_id": "hutbot_cfg:options:nope"})
    assert ack.await_args.kwargs["options"] == []


# --- republishing ---------------------------------------------------------------------

@pytest.mark.asyncio
async def test_a_save_republishes_the_home_tab_of_a_user_who_has_one_open():
    app = _app()
    _seed()
    hutbot.state.home_tab_channel[USER] = CHANNEL
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "trigger"),
            callback_id=views.VIEW_SECTION,
            values={**_element("trigger", _option(TRIGGER_MESSAGE)),
                    **_element("wait_time", _plain("45"))}))
    app.client.views_publish.assert_awaited()


@pytest.mark.asyncio
async def test_a_save_publishes_nothing_for_a_user_who_never_opened_the_home_tab():
    app = _app()
    _seed()
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "trigger"),
            callback_id=views.VIEW_SECTION,
            values={**_element("trigger", _option(TRIGGER_MESSAGE)),
                    **_element("wait_time", _plain("45"))}))
    app.client.views_publish.assert_not_awaited()


# --- run now --------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_run_now_uses_the_same_handler_as_the_run_command():
    app = _app()
    _seed()
    with _slack(), \
         patch('hutbot.commands.setters.run_config_now', new=AsyncMock()) as run:
        await handlers.handle_action(app, _body(), _action(
            "hutbot_cfg:run", value=fields.encode_meta(CHANNEL, "default")))
    assert run.await_args.args[3] == "default"


# --- export and import ----------------------------------------------------------------

def _export_of(config_name, config):
    return hutbot.configexport.dump_payload(
        hutbot.configexport.build_payload(config_name, config))


@pytest.mark.asyncio
async def test_the_export_button_opens_the_payload_without_writing():
    app = _app()
    configs = _seed({"default": {**copy.deepcopy(DEFAULT_CONFIG), "wait_time": 600}})
    with _slack():
        await handlers.handle_action(app, _body(), _action(
            "hutbot_cfg:export", value=fields.encode_meta(CHANNEL, "default")))
    view = app.client.views_push.await_args.kwargs["view"]
    assert view["title"]["text"] == "Export rule"
    assert configs["default"]["wait_time"] == 600


@pytest.mark.asyncio
async def test_exporting_a_rule_that_vanished_says_so():
    app = _app()
    _seed({})
    with _slack():
        await handlers.handle_action(app, _body(), _action(
            "hutbot_cfg:export", value=fields.encode_meta(CHANNEL, "gone")))
    assert app.client.views_push.await_args.kwargs["view"]["title"]["text"] == "Gone"


@pytest.mark.asyncio
async def test_the_import_button_opens_the_paste_form():
    app = _app()
    _seed()
    with _slack():
        await handlers.handle_action(app, _body(), _action(
            "hutbot_cfg:import", value=fields.encode_meta(CHANNEL, "default")))
    assert app.client.views_push.await_args.kwargs["view"]["title"]["text"] == "Import rule"


def _import_values(name, pasted):
    return {**_element(fields.BLOCK_NAME, _plain(name)),
            **_element(fields.BLOCK_IMPORT, _plain(pasted))}


@pytest.mark.asyncio
async def test_an_import_creates_a_rule_that_does_not_exist_yet():
    app = _app()
    configs = _seed()
    ack = AsyncMock()
    pasted = _export_of("nightly", {**copy.deepcopy(DEFAULT_CONFIG), "wait_time": 600,
                                    "trigger": TRIGGER_CRON, "cron": "0 9 * * 1-5"})
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default"), callback_id=views.VIEW_IMPORT,
            values=_import_values("nightly", pasted)))
    assert configs["nightly"]["wait_time"] == 600
    assert configs["nightly"]["cron"] == "0 9 * * 1-5"
    assert ack.await_args.kwargs["view"]["title"]["text"] == "Rule"


@pytest.mark.asyncio
async def test_an_import_replaces_a_rule_and_resets_what_the_export_left_out():
    # An export carries only what differs from the defaults, so it describes a whole rule
    # rather than patching whatever was there — the same semantics `config import` has.
    app = _app()
    configs = _seed({"default": {**copy.deepcopy(DEFAULT_CONFIG), "wait_time": 600,
                                 "pattern": "leftover", "only_work_days": True}})
    ack = AsyncMock()
    pasted = _export_of("src", {**copy.deepcopy(DEFAULT_CONFIG), "wait_time": 900})
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default"), callback_id=views.VIEW_IMPORT,
            values=_import_values("default", pasted)))
    assert configs["default"]["wait_time"] == 900
    assert configs["default"]["pattern"] is None
    assert configs["default"]["only_work_days"] is False


@pytest.mark.asyncio
async def test_an_import_keeps_the_config_object_the_scheduler_holds():
    app = _app()
    configs = _seed()
    original = configs["default"]
    ack = AsyncMock()
    pasted = _export_of("src", {**copy.deepcopy(DEFAULT_CONFIG), "wait_time": 900})
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default"), callback_id=views.VIEW_IMPORT,
            values=_import_values("default", pasted)))
    assert hutbot.state.channel_config[CHANNEL]["default"] is original


@pytest.mark.asyncio
async def test_an_import_round_trips_a_rule_into_another_name():
    app = _app()
    source = {**copy.deepcopy(DEFAULT_CONFIG), "wait_time": 600, "trigger": TRIGGER_CRON,
              "cron": "0 9 * * 1-5", "reply_message": "Anybody there?",
              "conditions": [{"variable": "message", "operator": "contains",
                              "value": "deploy", "case_sensitive": False}],
              "conditions_mode": CONDITION_MODE_ANY, "only_work_days": True,
              "hours": ["09:00", "17:00"]}
    configs = _seed({"default": copy.deepcopy(source)})
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default"), callback_id=views.VIEW_IMPORT,
            values=_import_values("copy", _export_of("default", source))))
    assert configs["copy"] == configs["default"]


@pytest.mark.asyncio
async def test_a_paste_that_is_not_json_is_refused_on_the_paste_field():
    app = _app()
    configs = _seed()
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default"), callback_id=views.VIEW_IMPORT,
            values=_import_values("default", "not json at all")))
    assert list(ack.await_args.kwargs["errors"]) == [block_id(fields.BLOCK_IMPORT)]
    assert configs["default"]["wait_time"] == DEFAULT_CONFIG["wait_time"]


@pytest.mark.asyncio
async def test_a_paste_naming_a_setting_that_does_not_exist_says_which():
    app = _app()
    _seed()
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default"), callback_id=views.VIEW_IMPORT,
            values=_import_values("default", '{"wait_tim": 600}')))
    assert "wait_tim" in ack.await_args.kwargs["errors"][block_id(fields.BLOCK_IMPORT)]


@pytest.mark.asyncio
async def test_a_paste_a_setter_would_refuse_is_refused_here_too():
    app = _app()
    configs = _seed()
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default"), callback_id=views.VIEW_IMPORT,
            values=_import_values("default", '{"trigger": "cron", "cron": "nope"}')))
    # Nothing in this form shows the cron field, so the message folds onto the paste field
    # with the setting named.
    folded = ack.await_args.kwargs["errors"][block_id(fields.BLOCK_IMPORT)]
    assert "Schedule:" in folded
    assert configs["default"]["trigger"] == TRIGGER_MESSAGE


@pytest.mark.asyncio
async def test_a_refused_paste_under_a_new_name_leaves_no_rule_behind():
    # Creating the rule first and validating after would leave an enabled default rule.
    app = _app()
    configs = _seed()
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default"), callback_id=views.VIEW_IMPORT,
            values=_import_values("fresh", '{"trigger": "cron", "cron": "nope"}')))
    assert ack.await_args.kwargs["response_action"] == "errors"
    assert "fresh" not in configs


@pytest.mark.asyncio
async def test_an_import_into_a_reserved_name_is_refused_on_the_name_field():
    app = _app()
    _seed()
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default"), callback_id=views.VIEW_IMPORT,
            values=_import_values("export", '{"wait_time": 600}')))
    assert list(ack.await_args.kwargs["errors"]) == [block_id(fields.BLOCK_NAME)]


@pytest.mark.asyncio
async def test_an_import_with_no_name_given_falls_back_to_the_exported_one():
    app = _app()
    configs = _seed()
    ack = AsyncMock()
    pasted = _export_of("from-the-envelope",
                        {**copy.deepcopy(DEFAULT_CONFIG), "wait_time": 600})
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default"), callback_id=views.VIEW_IMPORT,
            values=_import_values("", pasted)))
    assert configs["from-the-envelope"]["wait_time"] == 600


@pytest.mark.asyncio
async def test_a_non_member_cannot_import():
    app = _app()
    configs = _seed()
    ack = AsyncMock()
    with _slack(member=False):
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default"), callback_id=views.VIEW_IMPORT,
            values=_import_values("default", '{"wait_time": 900}')))
    assert configs["default"]["wait_time"] == DEFAULT_CONFIG["wait_time"]


# --- the modal stack ------------------------------------------------------------------

def _pushed_body(view_meta="", values=None, callback_id="", parent="VHUB"):
    """A submission from a view that was pushed onto another."""
    body = _body(view_meta, values=values, callback_id=callback_id)
    body["view"]["previous_view_id"] = parent
    body["view"]["root_view_id"] = "VHUB"
    return body


@pytest.mark.asyncio
async def test_a_saved_section_pops_rather_than_replacing_itself():
    """Slack caps the stack at three, and `response_action: "update"` puts the landing view in
    the *submitted* view's place instead of popping it — so a pushed form that answered its
    save that way left a second hub on the stack, and the third edit in one sitting got
    `push_limit_reached`. A plain ack pops; the view underneath is refreshed in place."""
    app = _app()
    configs = _seed()
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _pushed_body(
            fields.encode_meta(CHANNEL, "default", "trigger"),
            callback_id=views.VIEW_SECTION,
            values={**_element("trigger", _option(TRIGGER_MESSAGE)),
                    **_element("wait_time", _plain("45"))}))
    assert configs["default"]["wait_time"] == 2700
    # The pop: no response_action at all.
    assert ack.await_args.kwargs == {}
    # And the hub underneath now shows what was saved.
    assert app.client.views_update.await_args.kwargs["view_id"] == "VHUB"
    assert app.client.views_update.await_args.kwargs["view"]["title"]["text"] == "Rule"


@pytest.mark.asyncio
async def test_a_saved_escalation_pops_back_onto_the_buttons_it_cross_checks_with():
    app = _app()
    configs = _seed({"default": {**copy.deepcopy(DEFAULT_CONFIG),
                                 "buttons": [{"label": "Ack", "action": "ack", "value": ""}]}})
    ack = AsyncMock()
    values = {**_element("escalation_kind", _option("button")),
              **_element("escalation_timeout", _plain("15")),
              **_element("escalation_target", _option("Ack"))}
    with _slack():
        await handlers.handle_view_submission(app, ack, _pushed_body(
            fields.encode_meta(CHANNEL, "default", "escalation"),
            callback_id=views.VIEW_SECTION, values=values, parent="VBUTTONS"))
    assert configs["default"]["escalation_timeout"] == 900
    parent = app.client.views_update.await_args_list[0].kwargs
    assert parent["view_id"] == "VBUTTONS"
    assert parent["view"]["title"]["text"] == "Buttons"


@pytest.mark.asyncio
async def test_a_form_with_nothing_under_it_is_updated_in_place_instead():
    # "New rule" from the Home tab opens the modal, so there is nothing to pop back to.
    app = _app()
    configs = _seed()
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL), callback_id=views.VIEW_NEW_RULE,
            values=_element(fields.BLOCK_NAME, _plain("nightly"))))
    assert "nightly" in configs
    assert ack.await_args.kwargs["response_action"] == "update"
    app.client.views_update.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_section_is_pushed_so_slack_draws_the_way_back():
    app = _app()
    _seed()
    with _slack():
        await handlers.handle_action(app, _body(), _action(
            "hutbot_cfg:open:trigger", value=fields.encode_meta(CHANNEL, "default")))
    app.client.views_update.assert_not_awaited()
    assert app.client.views_push.await_args.kwargs["view"]["title"]["text"] == "Trigger"


@pytest.mark.asyncio
async def test_a_row_form_is_pushed_onto_its_list_like_every_other_form():
    app = _app()
    _seed()
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "buttons")),
            _action("hutbot_cfg:row:buttons:add", value=fields.encode_meta(CHANNEL, "default")))
    app.client.views_update.assert_not_awaited()
    assert app.client.views_push.await_args.kwargs["view"]["title"]["text"] == "New button"


@pytest.mark.asyncio
async def test_a_saved_row_pops_back_onto_its_list():
    app = _app()
    configs = _seed()
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _pushed_body(
            fields.encode_meta(CHANNEL, "default", "conditions", 0),
            callback_id=views.VIEW_CONDITION_ROW, values=_condition_values(),
            parent="VCONDITIONS"))
    assert len(configs["default"]["conditions"]) == 1
    assert ack.await_args.kwargs == {}
    parent = app.client.views_update.await_args_list[0].kwargs
    assert parent["view_id"] == "VCONDITIONS"
    assert parent["view"]["title"]["text"] == "Conditions"




# --- Where a log line came from (see `logutil.log_origin`) ----------------------------

def test_a_home_tab_open_is_described_by_the_ids_it_carries():
    assert handlers.describe_home_opened({"tab": "home", "user": "U1"}) == \
        "App Home home opened by U1"
    assert handlers.describe_home_opened({}) == "App Home tab opened by unknown viewer"


def test_a_config_ui_action_is_described_by_what_it_acts_on():
    body = {"user": {"id": "U1"}}
    action = _action("hutbot_cfg:open:trigger", value=fields.encode_meta(CHANNEL, "nightly"))
    assert handlers.describe_action(body, action) == \
        "config UI hutbot_cfg:open:trigger on rule 'nightly' in C12345 from U1"


def test_a_config_ui_action_on_a_whole_channel_names_only_the_channel():
    body = {"user": {"id": "U1"}, "view": {"private_metadata": fields.encode_meta(CHANNEL)}}
    assert handlers.describe_action(body, _action("hutbot_cfg:refresh")) == \
        "config UI hutbot_cfg:refresh on C12345 from U1"


def test_an_action_carrying_nothing_still_describes_itself():
    assert handlers.describe_action({}, {}) == "config UI ? on unknown channel from unknown user"


def test_a_config_ui_save_is_described_by_the_form_it_came_from():
    body = {"user": {"id": "U1"},
            "view": {"callback_id": "hutbot_cfg_view:section",
                     "private_metadata": fields.encode_meta(CHANNEL, "nightly", "trigger")}}
    assert handlers.describe_submission(body) == \
        "config UI save hutbot_cfg_view:section on rule 'nightly' in C12345 from U1"


def test_a_typeahead_lookup_is_described_by_its_action():
    body = {"user": {"id": "U1"}, "action_id": "hutbot_cfg:options:teams",
            "view": {"private_metadata": fields.encode_meta(CHANNEL, "nightly")}}
    assert handlers.describe_options(body) == \
        "config UI options hutbot_cfg:options:teams on rule 'nightly' in C12345 from U1"


# --- opening a modal versus moving the one that is open -------------------------------

@pytest.mark.asyncio
async def test_editing_a_rule_from_the_home_tab_opens_a_modal():
    """The Home tab is a view too, and its presses carry it. Taking that for an open modal
    made `views.update` rewrite the *tab* with the modal's blocks — which Slack accepts,
    rendering them there and dropping the submit and close buttons a home view has no chrome
    for. Every form then had a Back button and no way to save."""
    app = _app()
    _seed()
    with _slack():
        await handlers.handle_action(app, _home_body(), _action(
            "hutbot_cfg:rule", value=fields.encode_meta(CHANNEL, "default")))
    app.client.views_update.assert_not_awaited()
    view = app.client.views_open.await_args.kwargs["view"]
    assert view["type"] == "modal" and view["title"]["text"] == "Rule"


@pytest.mark.asyncio
async def test_a_new_rule_from_the_home_tab_opens_a_modal_with_a_save_button():
    app = _app()
    _seed()
    with _slack():
        await handlers.handle_action(app, _home_body(), _action(
            "hutbot_cfg:new_rule", value=fields.encode_meta(CHANNEL)))
    app.client.views_update.assert_not_awaited()
    view = app.client.views_open.await_args.kwargs["view"]
    assert view["submit"]["text"] == "Save"


@pytest.mark.asyncio
async def test_the_same_press_inside_a_modal_moves_that_modal():
    app = _app()
    _seed()
    with _slack():
        await handlers.handle_action(app, _body(), _action(
            "hutbot_cfg:rule", value=fields.encode_meta(CHANNEL, "default")))
    app.client.views_open.assert_not_awaited()
    assert app.client.views_update.await_args.kwargs["view_id"] == "V1"


@pytest.mark.asyncio
async def test_the_home_tab_is_never_the_target_of_a_modal_update():
    app = _app()
    _seed()
    with _slack(), patch('hutbot.apphome.handlers.log_error') as errored:
        # Every navigation that replaces a view is only reachable from inside a modal. Asking
        # for one from the tab must refuse, rather than write a modal's blocks into the tab —
        # where Slack renders them and drops the submit and close buttons.
        await handlers.handle_action(app, _home_body(), _action(
            "hutbot_cfg:toggle_enabled", value=fields.encode_meta(CHANNEL, "default")))
    app.client.views_update.assert_not_awaited()
    assert "has none" in errored.call_args.args[0]


@pytest.mark.asyncio
async def test_every_form_a_section_opens_can_be_saved():
    # The counterpart of the bug above, asserted on what the user actually receives.
    app = _app()
    _seed()
    with _slack():
        for section in views.SECTION_ORDER:
            app.client.views_push.reset_mock()
            await handlers.handle_action(app, _body(), _action(
                f"hutbot_cfg:open:{section}", value=fields.encode_meta(CHANNEL, "default")))
            view = app.client.views_push.await_args.kwargs["view"]
            has_inputs = any(block.get("type") == "input" for block in view["blocks"])
            assert has_inputs == ("submit" in view), (section, view.get("submit"))


# --- picking a variable ---------------------------------------------------------------

def _pick(field, variable):
    return {fields.block_id(f"{field}{fields.VARIABLE_PICK_SUFFIX}"):
            {"a": {"selected_option": {"value": variable}}}}


@pytest.mark.asyncio
async def test_choosing_a_variable_appends_it_to_the_field_without_saving():
    app = _app()
    configs = _seed()
    values = {**_element("action", _option(ACTION_REPLY)),
              **_element("reply_message", _plain("Anybody?")),
              **_pick("reply_message", "calendar_summary")}
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "message"), values=values),
            _action("hutbot_cfg:render:reply_message:pick"))
    view = app.client.views_update.await_args.kwargs["view"]
    element = [block["element"] for block in view["blocks"]
               if fields.field_of(block.get("block_id", "")) == "reply_message"][0]
    assert element["initial_value"] == "Anybody? {{calendar_summary}}"
    # A redraw is not a write.
    assert configs["default"]["reply_message"] == DEFAULT_CONFIG["reply_message"]


@pytest.mark.asyncio
async def test_choosing_a_variable_into_an_empty_field_adds_no_leading_space():
    app = _app()
    _seed()
    values = {**_element("action", _option(ACTION_REPLY)),
              **_element("reply_message", _plain("")),
              **_pick("reply_message", "message")}
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "message"), values=values),
            _action("hutbot_cfg:render:reply_message:pick"))
    view = app.client.views_update.await_args.kwargs["view"]
    element = [block["element"] for block in view["blocks"]
               if fields.field_of(block.get("block_id", "")) == "reply_message"][0]
    assert element["initial_value"] == "{{message}}"


@pytest.mark.asyncio
async def test_a_redraw_that_is_not_an_insertion_leaves_the_text_alone():
    app = _app()
    _seed()
    values = {**_element("action", _option(ACTION_POST_CHANNEL)),
              **_element("reply_message", _plain("Anybody?"))}
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "message"), values=values),
            _action("hutbot_cfg:render:action"))
    view = app.client.views_update.await_args.kwargs["view"]
    element = [block["element"] for block in view["blocks"]
               if fields.field_of(block.get("block_id", "")) == "reply_message"][0]
    assert element["initial_value"] == "Anybody?"


@pytest.mark.asyncio
async def test_a_variable_can_be_added_to_an_acknowledgement_text():
    app = _app()
    _seed()
    values = {**_element("label", _plain("Got it")),
              **_element("action", _option("ack")),
              **_element("value", _plain("Thanks")),
              **_pick("value", "press_user")}
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "buttons", 0), values=values),
            _action("hutbot_cfg:render:value:pick"))
    view = app.client.views_update.await_args.kwargs["view"]
    element = [block["element"] for block in view["blocks"]
               if fields.field_of(block.get("block_id", "")) == "value"][0]
    assert element["initial_value"] == "Thanks {{press_user}}"


@pytest.mark.asyncio
async def test_unfolding_the_reference_keeps_what_was_typed_and_costs_no_depth():
    # Block Kit has no collapsible section, so the fold is a redraw of this same view: no
    # push, and the form is rebuilt from its own state rather than from storage.
    app = _app()
    configs = _seed()
    values = {**_element("action", _option(ACTION_REPLY)),
              **_element("reply_message", _plain("Half-written…"))}
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "message"), values=values),
            _action("hutbot_cfg:variables:reply_message"))
    app.client.views_push.assert_not_awaited()
    view = app.client.views_update.await_args.kwargs["view"]
    element = [block["element"] for block in view["blocks"]
               if fields.field_of(block.get("block_id", "")) == "reply_message"][0]
    assert element["initial_value"] == "Half-written…"
    assert "Every variable" in json.dumps(view)
    # A redraw is not a write.
    assert configs["default"]["reply_message"] == DEFAULT_CONFIG["reply_message"]


@pytest.mark.asyncio
async def test_the_toggle_folds_the_reference_back_away():
    app = _app()
    _seed()
    values = {**_element("action", _option(ACTION_REPLY)),
              **_element("reply_message", _plain("Anybody?"))}
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "message",
                                          variables_expanded=True), values=values),
            _action("hutbot_cfg:variables:reply_message"))
    view = app.client.views_update.await_args.kwargs["view"]
    assert "Every variable" not in json.dumps(view)


@pytest.mark.asyncio
async def test_an_unfolded_reference_survives_another_redraw_of_the_form():
    # The fold lives in the view's metadata, so changing the action does not close it.
    app = _app()
    _seed()
    values = {**_element("action", _option(ACTION_POST_CHANNEL)),
              **_element("reply_message", _plain("Anybody?"))}
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "message",
                                          variables_expanded=True), values=values),
            _action("hutbot_cfg:render:action"))
    view = app.client.views_update.await_args.kwargs["view"]
    assert "Every variable" in json.dumps(view)


@pytest.mark.asyncio
async def test_an_acknowledgement_text_can_unfold_the_reference_at_full_depth():
    app = _app()
    _seed()
    values = {**_element("label", _plain("Got it")),
              **_element("action", _option("ack")),
              **_element("value", _plain("Thanks"))}
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "buttons", 0), values=values),
            _action("hutbot_cfg:variables:value"))
    app.client.views_push.assert_not_awaited()
    view = app.client.views_update.await_args.kwargs["view"]
    assert "Every variable" in json.dumps(view)
    element = [block["element"] for block in view["blocks"]
               if fields.field_of(block.get("block_id", "")) == "value"][0]
    assert element["initial_value"] == "Thanks"


@pytest.mark.asyncio
async def test_the_opsgenie_schedules_are_offered_as_a_list():
    ack = AsyncMock()
    with patch('hutbot.opsgenie.load_opsgenie_tokens',
               return_value=OpsGenieTokens("alert", "api")), \
         patch('hutbot.opsgenie.list_schedule_names',
               new=AsyncMock(return_value=(["Platform on-call", "Network on-call"], ""))):
        await handlers.handle_options(_app(), ack, {
            "action_id": "hutbot_cfg:options:opsgenie_schedule_name", "value": "platf",
            "user": {"id": USER}})
    assert [option["value"] for option in ack.await_args.kwargs["options"]] == ["Platform on-call"]


@pytest.mark.asyncio
async def test_opsgenie_schedules_that_cannot_be_listed_are_logged_not_faked():
    ack = AsyncMock()
    with patch('hutbot.opsgenie.load_opsgenie_tokens',
               return_value=OpsGenieTokens("alert", "")), \
         patch('hutbot.opsgenie.list_schedule_names',
               new=AsyncMock(return_value=([], "OpsGenie on-call lookups are not configured."))), \
         patch('hutbot.apphome.handlers.log_warning') as warned:
        await handlers.handle_options(_app(), ack, {
            "action_id": "hutbot_cfg:options:opsgenie_schedule_name", "user": {"id": USER}})
    assert ack.await_args.kwargs["options"] == []
    assert "not configured" in warned.call_args.args[0]


@pytest.mark.asyncio
async def test_a_saved_form_never_leaves_a_second_view_on_the_stack():
    """The regression that produced `push_limit_reached`: three save-then-edit cycles used to
    leave three hubs stacked up, and the fourth push was refused. Each cycle must push once
    and pop once, so the depth after any number of them is the same as before."""
    app = _app()
    _seed()
    ack = AsyncMock()
    rule = fields.encode_meta(CHANNEL, "default")
    depth, worst = 1, 1  # the hub is already open

    with _slack():
        for _ in range(5):
            app.client.views_push.reset_mock()
            await handlers.handle_action(app, _body(), _action("hutbot_cfg:open:trigger",
                                                               value=rule))
            depth += app.client.views_push.await_count
            worst = max(worst, depth)

            ack.reset_mock()
            await handlers.handle_view_submission(app, ack, _pushed_body(
                fields.encode_meta(CHANNEL, "default", "trigger"),
                callback_id=views.VIEW_SECTION,
                values={**_element("trigger", _option(TRIGGER_MESSAGE)),
                        **_element("wait_time", _plain("45"))}))
            # A plain ack pops; a `response_action` of "update" would not.
            assert ack.await_args.kwargs == {}
            depth -= 1

    assert depth == 1, "the stack grew across save-then-edit cycles"
    assert worst <= 3, "Slack allows three views in a stack"


@pytest.mark.asyncio
async def test_the_deepest_route_through_the_ui_stays_within_slacks_three():
    """Nothing the UI opens goes past three, which is Slack's limit. The variable reference is
    what would have: as a view of its own it was a fourth on this route, and as a fold into
    the form that asks for it, it is none."""
    app = _app()
    _seed()
    rule = fields.encode_meta(CHANNEL, "default")

    async def pushed_by(body, action):
        app.client.views_push.reset_mock()
        await handlers.handle_action(app, body, action)
        return app.client.views_push.await_count

    with _slack():
        depth = 1  # the hub
        depth += await pushed_by(_body(), _action("hutbot_cfg:open:buttons", value=rule))
        assert depth == 2, "the button list"
        depth += await pushed_by(_body(fields.encode_meta(CHANNEL, "default", "buttons")),
                                 _action("hutbot_cfg:row:buttons:add", value=rule))
        assert depth == 3, "the row form"

        # And from the bottom of the budget the reference still opens, because unfolding it
        # is a redraw of this view rather than a fourth one.
        depth += await pushed_by(_body(fields.encode_meta(CHANNEL, "default", "buttons", 0)),
                                 _action("hutbot_cfg:variables:value"))
        assert depth == 3



# --- who may configure: the same people who may run commands -----------------------------

def _guest():
    return patch('hutbot.access._fetch_account', new=AsyncMock(
        return_value={"id": USER, "team_id": TEAM, "is_restricted": True}))


@pytest.mark.asyncio
async def test_a_guest_gets_a_refusal_instead_of_the_home_tab():
    app = _app()
    _seed()
    with _slack(), _guest():
        await handlers.handle_app_home_opened(app, {"tab": "home", "user": USER})
    text = json.dumps(_published(app))
    assert "guest accounts cannot run commands" in text
    assert CHANNEL not in text


@pytest.mark.asyncio
async def test_a_guest_in_the_channel_opens_nothing():
    app = _app()
    _seed()
    with _slack(), _guest():
        await handlers.handle_action(app, _body(view_id=""),
                                     _action("hutbot_cfg:pick_rule",
                                             value=fields.encode_meta(CHANNEL)))
    app.client.views_open.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_save_from_a_member_of_another_workspace_is_refused():
    app = _app()
    _seed()
    ack = AsyncMock()
    with _slack(), patch('hutbot.access._fetch_account', new=AsyncMock(
            return_value={"id": USER, "team_id": "T0OTHER"})):
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "trigger"), callback_id=views.VIEW_SECTION,
            values=_element("wait_time", _plain("45"))))
    assert ack.await_args.kwargs["response_action"] == "update"
    assert "not a member of this workspace" in json.dumps(ack.await_args.kwargs["view"])
    assert hutbot.state.channel_config[CHANNEL]["default"]["wait_time"] == DEFAULT_CONFIG["wait_time"]


@pytest.mark.asyncio
async def test_a_guest_is_offered_no_team_names():
    _seed_user_caches()
    ack = AsyncMock()
    with _guest():
        await handlers.handle_options(_app(), ack, {"action_id": "hutbot_cfg:options:teams",
                                                    "value": "", "user": {"id": USER}})
    assert ack.await_args.kwargs["options"] == []


# --- post_channel: only into a channel the saver is in -------------------------------------

def _post_channel_values(target):
    return {**_element("action", _option(ACTION_POST_CHANNEL)),
            **_element("action_target", {"type": "conversations_select",
                                        "selected_conversation": target}),
            **_element("reply_message", _plain("Heads up"))}


@pytest.mark.asyncio
@pytest.mark.parametrize("member_of_target", [True, False])
async def test_a_rule_posts_only_into_a_channel_its_saver_is_in(member_of_target):
    app = _app()
    configs = _seed()
    ack = AsyncMock()
    in_channel = AsyncMock(side_effect=lambda app, channel_id, user_id:
                           channel_id == CHANNEL or member_of_target)
    with _slack(), patch('hutbot.slackcache.is_user_in_channel', new=in_channel):
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "message"), callback_id=views.VIEW_SECTION,
            values=_post_channel_values("C99999")))
    in_channel.assert_any_await(app, "C99999", USER)
    if member_of_target:
        assert configs["default"]["action"] == ACTION_POST_CHANNEL
        assert configs["default"]["action_target"] == "C99999"
    else:
        assert ack.await_args.kwargs["response_action"] == "errors"
        assert "member of" in ack.await_args.kwargs["errors"][block_id("action_target")]
        assert configs["default"]["action"] == DEFAULT_CONFIG["action"]


# --- rows addressed by index, checked by content -------------------------------------------

def _three_conditions():
    rows = [{"variable": "message", "operator": "contains", "value": f"v{i}",
             "case_sensitive": False} for i in range(3)]
    return _seed({"default": {**copy.deepcopy(DEFAULT_CONFIG), "conditions": rows}})


def _fingerprint(index):
    return fields.row_fingerprint(handlers._configs(CHANNEL)["default"]["conditions"][index])


@pytest.mark.asyncio
async def test_a_row_form_opened_before_someone_else_deleted_an_earlier_row_writes_nothing():
    app = _app()
    configs = _three_conditions()
    opened_on = _fingerprint(1)
    del configs["default"]["conditions"][0]  # index 1 is now "v2"
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "conditions", 1, extra={"h": opened_on}),
            callback_id=views.VIEW_CONDITION_ROW, values=_condition_values(value="changed")))
    assert ack.await_args.kwargs["response_action"] == "errors"
    assert [row["value"] for row in configs["default"]["conditions"]] == ["v1", "v2"]


@pytest.mark.asyncio
async def test_a_row_form_whose_row_is_unchanged_saves_into_it():
    app = _app()
    configs = _three_conditions()
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "conditions", 1, extra={"h": _fingerprint(1)}),
            callback_id=views.VIEW_CONDITION_ROW, values=_condition_values(value="changed")))
    assert [row["value"] for row in configs["default"]["conditions"]] == ["v0", "changed", "v2"]


@pytest.mark.asyncio
async def test_a_stale_delete_from_the_list_deletes_nothing():
    app = _app()
    configs = _three_conditions()
    drawn_for = _fingerprint(1)
    del configs["default"]["conditions"][0]
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "conditions")),
            _action("hutbot_cfg:row:conditions:menu:1", selected=f"delete:1:{drawn_for}"))
    assert [row["value"] for row in configs["default"]["conditions"]] == ["v1", "v2"]
    assert app.client.views_push.await_args.kwargs["view"]["title"]["text"] == "Not deleted"


@pytest.mark.asyncio
async def test_a_confirmed_delete_of_a_row_changed_meanwhile_deletes_nothing():
    app = _app()
    configs = _three_conditions()
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "conditions")),
            _action("hutbot_cfg:row:conditions:menu:1", selected=f"delete:1:{_fingerprint(1)}"))
    asked = app.client.views_push.await_args.kwargs["view"]
    del configs["default"]["conditions"][0]
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            asked["private_metadata"], callback_id=views.VIEW_DELETE_ROW))
    assert [row["value"] for row in configs["default"]["conditions"]] == ["v1", "v2"]
    assert ack.await_args.kwargs["view"]["title"]["text"] == "Not deleted"


def test_the_row_menu_names_the_row_it_was_drawn_for():
    config = {**copy.deepcopy(DEFAULT_CONFIG),
              "conditions": [{"variable": "message", "operator": "contains", "value": "v0",
                              "case_sensitive": False}]}
    view = views.conditions_view(handlers._meta(), CHANNEL, "default", config)
    values = {option["value"] for block in view["blocks"]
              for option in (block.get("accessory") or {}).get("options", [])}
    fingerprint = fields.row_fingerprint(config["conditions"][0])
    assert values == {f"edit:0:{fingerprint}", f"delete:0:{fingerprint}"}


# --- redraws -------------------------------------------------------------------------------

def _redrawn(app):
    return app.client.views_update.await_args.kwargs["view"]


def _target_element(view):
    return [block["element"] for block in view["blocks"]
            if fields.field_of(block.get("block_id", "")) == "action_target"][0]


@pytest.mark.asyncio
async def test_ticking_the_template_box_turns_a_user_picker_into_text():
    app = _app()
    _seed()
    values = {**_element("action", _option(ACTION_DM_USER)),
              **_element(fields.BLOCK_TARGET_TEMPLATE,
                         {"type": "checkboxes", "selected_options": [{"value": "on"}]}),
              **_element("action_target", {"type": "users_select", "selected_user": "U77777"}),
              **_element("reply_message", _plain("Hi"))}
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "message"), values=values),
            _action(f"hutbot_cfg:render:{fields.BLOCK_TARGET_TEMPLATE}"))
    assert _target_element(_redrawn(app))["type"] == "plain_text_input"


@pytest.mark.asyncio
async def test_switching_from_a_channel_to_a_user_target_starts_the_user_picker_empty():
    # Slack refuses a whole view whose users_select starts on a channel id.
    app = _app()
    _seed()
    values = {**_element("action", _option(ACTION_DM_USER)),
              **_element("action_target", {"type": "conversations_select",
                                          "selected_conversation": "C99999"}),
              **_element("reply_message", _plain("Hi"))}
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "message"), values=values),
            _action("hutbot_cfg:render:action"))
    element = _target_element(_redrawn(app))
    assert element["type"] == "users_select"
    assert "initial_user" not in element


@pytest.mark.asyncio
async def test_every_redraw_gives_the_inputs_a_new_identity_so_slack_shows_the_new_values():
    # Slack keeps typed input over `initial_value` while block and action id stay the same, so
    # an inserted variable would otherwise never appear.
    app = _app()
    _seed()
    values = {**_element("action", _option(ACTION_REPLY)),
              **_element("reply_message", _plain("Hi")),
              **_pick("reply_message", "user")}
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "message"), values=values),
            _action("hutbot_cfg:render:reply_message:pick"))
    first = _redrawn(app)
    inputs = [block["element"]["action_id"] for block in first["blocks"]
              if block.get("type") == "input"]
    assert inputs and all(action.endswith(":r1") for action in inputs)

    with _slack():
        await handlers.handle_action(
            app, _body(first["private_metadata"], values=values),
            _action("hutbot_cfg:render:action:r1"))
    assert all(block["element"]["action_id"].endswith(":r2")
               for block in _redrawn(app)["blocks"] if block.get("type") == "input")


@pytest.mark.asyncio
async def test_two_rows_added_at_the_same_time_are_both_kept():
    # Both Add forms opened on a list of three, so both carry index 3.
    app = _app()
    configs = _three_conditions()
    for value in ("first", "second"):
        ack = AsyncMock()
        with _slack():
            await handlers.handle_view_submission(app, ack, _body(
                fields.encode_meta(CHANNEL, "default", "conditions", 3,
                                   extra={"h": fields.NEW_ROW}),
                callback_id=views.VIEW_CONDITION_ROW, values=_condition_values(value=value)))
    assert [row["value"] for row in configs["default"]["conditions"]] == \
        ["v0", "v1", "v2", "first", "second"]


@pytest.mark.asyncio
async def test_a_refused_new_row_reports_on_the_form_it_came_from():
    app = _app()
    configs = _three_conditions()
    configs["default"]["conditions"].append(
        {"variable": "message", "operator": "contains", "value": "v3", "case_sensitive": False})
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "conditions", 3, extra={"h": fields.NEW_ROW}),
            callback_id=views.VIEW_CONDITION_ROW,
            values=_condition_values(operator="regex", value="(unclosed")))
    assert ack.await_args.kwargs["response_action"] == "errors"
    assert block_id("value") in ack.await_args.kwargs["errors"]
    assert len(configs["default"]["conditions"]) == 4


# --- Slack's three-second deadline ---------------------------------------------------------

@pytest.mark.asyncio
async def test_a_slow_save_is_acked_in_time_and_then_shows_its_outcome():
    app = _app()
    configs = _seed()
    ack = AsyncMock()
    real_apply = hutbot.webui_backend.ui_apply_config

    async def slow_apply(*args, **kwargs):
        await asyncio.sleep(0.1)
        return await real_apply(*args, **kwargs)

    with _slack(), patch.object(handlers, '_ACK_DEADLINE_SECONDS', 0.01), \
         patch('hutbot.webui_backend.ui_apply_config', new=slow_apply):
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "trigger"), callback_id=views.VIEW_SECTION,
            values=_element("wait_time", _plain("45"))))
    ack.assert_awaited_once()
    saving = ack.await_args.kwargs["view"]
    assert "Saving…" in saving["blocks"][0]["elements"][0]["text"]
    assert saving["callback_id"].endswith(views.VIEW_SECTION)
    assert configs["default"]["wait_time"] == 2700
    final = [call.kwargs for call in app.client.views_update.await_args_list
             if call.kwargs.get("view_id") == "V1"][-1]["view"]
    assert "Saving…" not in json.dumps(final, ensure_ascii=False)


@pytest.mark.asyncio
async def test_a_slow_refused_save_lists_why_in_place_of_the_form():
    app = _app()
    _seed()
    ack = AsyncMock()

    async def slow_refusal(*args, **kwargs):
        await asyncio.sleep(0.1)
        return False, {"wait_time": "Too long."}

    with _slack(), patch.object(handlers, '_ACK_DEADLINE_SECONDS', 0.01), \
         patch('hutbot.webui_backend.ui_apply_config', new=slow_refusal):
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "trigger"), callback_id=views.VIEW_SECTION,
            values=_element("wait_time", _plain("45"))))
    ack.assert_awaited_once()
    final = app.client.views_update.await_args.kwargs
    assert final["view_id"] == "V1"
    assert "Too long." in json.dumps(final["view"]["blocks"][0])
    # The form itself comes back, with its inputs under the same ids, so what was typed stays.
    assert final["view"]["callback_id"].endswith(views.VIEW_SECTION)
    assert "state" not in final["view"] and "id" not in final["view"]


@pytest.mark.asyncio
async def test_two_overlapping_saves_in_one_channel_both_land():
    # Each reads the stored rule, overlays its form and writes the whole rule back; unserialized,
    # the second would write over the first.
    app = _app()
    configs = _three_conditions()
    real_apply = hutbot.webui_backend.ui_apply_config

    async def slow_apply(*args, **kwargs):
        await asyncio.sleep(0.05)
        return await real_apply(*args, **kwargs)

    async def add(value):
        # Two people's forms, so two views.
        with patch('hutbot.webui_backend.ui_apply_config', new=slow_apply):
            await handlers.handle_view_submission(app, AsyncMock(), _body(
                fields.encode_meta(CHANNEL, "default", "conditions", 3,
                                   extra={"h": fields.NEW_ROW}), view_id=f"V-{value}",
                callback_id=views.VIEW_CONDITION_ROW, values=_condition_values(value=value)))

    with _slack():
        await asyncio.gather(add("first"), add("second"))
    assert sorted(row["value"] for row in configs["default"]["conditions"][3:]) == ["first", "second"]


@pytest.mark.asyncio
async def test_an_import_under_a_new_name_creates_the_rule_from_the_paste_in_one_write():
    app = _app()
    configs = _seed()
    created = []
    real_save = AsyncMock(side_effect=lambda: created.append(
        copy.deepcopy(hutbot.state.channel_config[CHANNEL].get("fresh"))))
    with _slack(), patch('hutbot.persistence.save_configuration', new=real_save):
        await handlers.handle_view_submission(app, AsyncMock(), _body(
            fields.encode_meta(CHANNEL, "default"), callback_id=views.VIEW_IMPORT,
            values=_import_values("fresh", '{"enabled": false}')))
    assert configs["fresh"]["enabled"] is False
    assert created == [configs["fresh"]]  # never stored with the defaults first


@pytest.mark.asyncio
async def test_a_save_refuses_to_write_over_a_change_made_elsewhere_while_it_was_validated():
    app = _app()
    configs = _seed()
    real_validate = hutbot.webui_backend.validate_config_payload

    async def validate_while_a_slash_command_edits(*args, **kwargs):
        result = await real_validate(*args, **kwargs)
        configs["default"]["reply_message"] = "Set by a slash command meanwhile"
        return result

    ack = AsyncMock()
    with _slack(), patch('hutbot.webui_backend.validate_config_payload',
                         new=validate_while_a_slash_command_edits):
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "trigger"), callback_id=views.VIEW_SECTION,
            values=_element("wait_time", _plain("45"))))
    assert ack.await_args.kwargs["response_action"] == "errors"
    assert configs["default"]["reply_message"] == "Set by a slash command meanwhile"
    assert configs["default"]["wait_time"] == DEFAULT_CONFIG["wait_time"]


# --- OpsGenie schedule options: cached, and answered within Slack's deadline ----------------

def _schedule_request(value=""):
    return {"action_id": "hutbot_cfg:options:opsgenie_schedule_name", "value": value,
            "user": {"id": USER}}


@pytest.mark.asyncio
async def test_the_schedules_are_read_once_for_many_keystrokes():
    listing = AsyncMock(return_value=(["Platform on-call"], ""))
    with patch('hutbot.opsgenie.load_opsgenie_tokens', return_value=OpsGenieTokens("a", "api")), \
         patch('hutbot.opsgenie.list_schedule_names', new=listing):
        for typed in ("p", "pl", "pla"):
            ack = AsyncMock()
            await handlers.handle_options(_app(), ack, _schedule_request(typed))
            assert [option["value"] for option in ack.await_args.kwargs["options"]] == ["Platform on-call"]
    listing.assert_awaited_once()


@pytest.mark.asyncio
async def test_a_slow_schedule_listing_is_answered_in_time_and_serves_the_next_request():
    async def slow_listing(token):
        await asyncio.sleep(0.1)
        return ["Platform on-call"], ""

    with patch('hutbot.opsgenie.load_opsgenie_tokens', return_value=OpsGenieTokens("a", "api")), \
         patch('hutbot.opsgenie.list_schedule_names', new=slow_listing), \
         patch.object(handlers, '_OPTIONS_DEADLINE_SECONDS', 0.01):
        ack = AsyncMock()
        await handlers.handle_options(_app(), ack, _schedule_request())
        assert ack.await_args.kwargs["options"] == []
        await hutbot.state._opsgenie_schedule_refresh
        ack = AsyncMock()
        await handlers.handle_options(_app(), ack, _schedule_request())
        assert [option["value"] for option in ack.await_args.kwargs["options"]] == ["Platform on-call"]


@pytest.mark.asyncio
async def test_a_feed_url_swapped_for_another_on_the_same_host_counts_as_a_change_meanwhile():
    # Both URLs show as `cal.example.com/…`, so a redacted comparison would miss the swap and
    # the save would write the old feed back.
    app = _app()
    configs = _seed({"default": {**copy.deepcopy(DEFAULT_CONFIG),
                                 "calendar_url": "https://cal.example.com/OLD/rota.ics"}})
    real_validate = hutbot.webui_backend.validate_config_payload

    async def validate_while_the_feed_changes(*args, **kwargs):
        result = await real_validate(*args, **kwargs)
        configs["default"]["calendar_url"] = "https://cal.example.com/NEW/rota.ics"
        return result

    ack = AsyncMock()
    with _slack(), patch('hutbot.webui_backend.validate_config_payload',
                         new=validate_while_the_feed_changes):
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "trigger"), callback_id=views.VIEW_SECTION,
            values=_element("wait_time", _plain("45"))))
    assert ack.await_args.kwargs["response_action"] == "errors"
    assert configs["default"]["calendar_url"] == "https://cal.example.com/NEW/rota.ics"


# --- a trigger is spent before it expires ---------------------------------------------------

def _slow_access(refusal=""):
    async def slow(app, user_id, actor_is_bot=False):
        await asyncio.sleep(0.05)
        return refusal
    return patch('hutbot.access.command_refusal', new=slow)


@pytest.mark.asyncio
async def test_a_slow_check_opens_a_loading_view_in_time_and_then_fills_it():
    app = _app()
    _seed()
    app.client.views_open.return_value = {"view": {"id": "VLOAD"}}
    with _slack(), _slow_access(), patch.object(handlers, '_TRIGGER_DEADLINE_SECONDS', 0.01):
        await handlers.handle_action(app, _body(view_id=""),
                                     _action("hutbot_cfg:pick_rule",
                                             value=fields.encode_meta(CHANNEL)))
    assert app.client.views_open.await_args.kwargs["view"]["title"]["text"] == "Loading…"
    filled = app.client.views_update.await_args.kwargs
    assert filled["view_id"] == "VLOAD"
    assert filled["view"]["title"]["text"] == "Pick a rule"


@pytest.mark.asyncio
async def test_a_slow_refusal_says_so_in_the_loading_view():
    app = _app()
    _seed()
    app.client.views_push.return_value = {"view": {"id": "VLOAD"}}
    with _slack(), _slow_access("guest accounts cannot run commands"), \
         patch.object(handlers, '_TRIGGER_DEADLINE_SECONDS', 0.01):
        await handlers.handle_action(app, _body(fields.encode_meta(CHANNEL, "default")),
                                     _action("hutbot_cfg:open:trigger",
                                             value=fields.encode_meta(CHANNEL, "default")))
    filled = app.client.views_update.await_args.kwargs
    assert filled["view_id"] == "VLOAD"
    assert "guest accounts cannot run commands" in json.dumps(filled["view"])


@pytest.mark.asyncio
async def test_a_quick_check_opens_the_view_directly():
    app = _app()
    _seed()
    with _slack():
        await handlers.handle_action(app, _body(view_id=""),
                                     _action("hutbot_cfg:pick_rule",
                                             value=fields.encode_meta(CHANNEL)))
    app.client.views_open.assert_awaited_once()
    assert app.client.views_open.await_args.kwargs["view"]["title"]["text"] == "Pick a rule"


@pytest.mark.asyncio
async def test_a_redraw_gives_back_a_calendar_url_just_typed_in_full():
    app = _app()
    _seed({"default": {**copy.deepcopy(DEFAULT_CONFIG), "calendar_builtin": "hotline"}})
    typed = "https://cal.example.com/NEWTOKEN/rota.ics"
    values = {**_element("calendar_builtin", _option(fields.NO_OPTION_VALUE)),
              **_element("calendar_url", _plain(typed))}
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "calendar"), values=values),
            _action("hutbot_cfg:render:calendar_builtin"))
    element = [block["element"] for block in _redrawn(app)["blocks"]
               if fields.field_of(block.get("block_id", "")) == "calendar_url"][0]
    assert element["initial_value"] == typed


@pytest.mark.asyncio
async def test_a_redraw_sends_the_views_hash_and_yields_to_a_newer_one():
    # Two quick changes to a select can finish out of order; the older redraw must not win.
    app = _app()
    _seed()

    async def newer_landed_meanwhile(view_id, view, hash=None):
        hutbot.state._apphome_latest_redraw[view_id] += 1  # a newer interaction arrived
        raise SlackApiError("stale", {"ok": False, "error": "hash_conflict"})

    app.client.views_update.side_effect = newer_landed_meanwhile
    body = _body(fields.encode_meta(CHANNEL, "default", "trigger"),
                 values=_element("trigger", _option(TRIGGER_MESSAGE)))
    body["view"]["hash"] = "H1"
    with _slack(), patch('hutbot.apphome.handlers.log_error') as logged:
        await handlers.handle_action(app, body, _action("hutbot_cfg:render:trigger"))
    app.client.views_update.assert_awaited_once()
    assert app.client.views_update.await_args.kwargs["hash"] == "H1"
    logged.assert_not_called()


@pytest.mark.asyncio
async def test_an_options_request_whose_check_is_slow_is_answered_empty_in_time():
    async def slow_check(app, user_id, actor_is_bot=False):
        await asyncio.sleep(0.1)
        return ""

    ack = AsyncMock()
    _seed_user_caches()
    with patch('hutbot.access.command_refusal', new=slow_check), \
         patch.object(handlers, '_OPTIONS_DEADLINE_SECONDS', 0.01):
        await handlers.handle_options(_app(), ack, {"action_id": "hutbot_cfg:options:teams",
                                                    "value": "", "user": {"id": USER}})
    assert ack.await_args.kwargs["options"] == []


@pytest.mark.asyncio
async def test_a_second_save_of_a_form_still_saving_is_refused():
    app = _app()
    configs = _three_conditions()
    real_apply = hutbot.webui_backend.ui_apply_config

    async def slow_apply(*args, **kwargs):
        await asyncio.sleep(0.05)
        return await real_apply(*args, **kwargs)

    acks = [AsyncMock(), AsyncMock()]

    async def submit(ack):
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "conditions", 3, extra={"h": fields.NEW_ROW}),
            view_id="VFORM", callback_id=views.VIEW_CONDITION_ROW,
            values=_condition_values(value="once")))

    with _slack(), patch('hutbot.webui_backend.ui_apply_config', new=slow_apply):
        await asyncio.gather(submit(acks[0]), submit(acks[1]))
    assert [row["value"] for row in configs["default"]["conditions"]].count("once") == 1
    assert acks[1].await_args.kwargs["response_action"] == "errors"


@pytest.mark.asyncio
async def test_two_quick_redraws_from_one_view_end_on_the_newer_selection():
    app = _app()
    _seed()
    landed = []

    async def views_update(view_id, view, hash=None):
        # The older redraw lands first; the newer one then carries a stale hash.
        if hash is not None and landed:
            raise SlackApiError("stale", {"ok": False, "error": "hash_conflict"})
        landed.append(view)

    app.client.views_update.side_effect = views_update
    release_older = asyncio.Event()
    real_check = handlers._edit_refusal

    async def check(app_, channel_id, user_id):
        if not release_older.is_set() and not check.seen:
            check.seen = True
            await release_older.wait()
        return await real_check(app_, channel_id, user_id)
    check.seen = False

    def body_for(trigger):
        body = _body(fields.encode_meta(CHANNEL, "default", "trigger"),
                     values=_element("trigger", _option(trigger)))
        body["view"]["hash"] = "H1"
        return body

    async def newer_then_release():
        await handlers.handle_action(app, body_for("manual"), _action("hutbot_cfg:render:trigger"))

    with _slack(), patch.object(handlers, '_edit_refusal', new=check):
        older = asyncio.ensure_future(
            handlers.handle_action(app, body_for("cron"), _action("hutbot_cfg:render:trigger")))
        await asyncio.sleep(0)
        newer = asyncio.ensure_future(newer_then_release())
        await asyncio.sleep(0.01)
        release_older.set()
        await asyncio.gather(older, newer)

    last = landed[-1]
    trigger = [block["element"] for block in last["blocks"]
               if fields.field_of(block.get("block_id", "")) == "trigger"][0]
    assert trigger["initial_option"]["value"] == "manual"


@pytest.mark.asyncio
async def test_two_redraws_from_one_view_give_their_inputs_different_ids():
    app = _app()
    _seed()
    for trigger in ("cron", "manual"):
        with _slack():
            await handlers.handle_action(
                app, _body(fields.encode_meta(CHANNEL, "default", "trigger"),
                           values=_element("trigger", _option(trigger))),
                _action("hutbot_cfg:render:trigger"))
    first, second = [call.kwargs["view"] for call in app.client.views_update.await_args_list[-2:]]
    ids = lambda view: {block["element"]["action_id"] for block in view["blocks"]
                        if block.get("type") == "input"}
    assert ids(first).isdisjoint(ids(second))


@pytest.mark.asyncio
async def test_a_long_rule_name_reads_back_after_a_restart():
    # The stand-in mapping lives in memory; the names on record rebuild it.
    app = _app()
    long_name = "r" * 200
    configs = _seed({"default": copy.deepcopy(DEFAULT_CONFIG), long_name: copy.deepcopy(DEFAULT_CONFIG)})
    stand_in = fields.option_value(long_name)
    fields._long_option_values.clear()  # what a restart leaves
    values = {**_element("label", _plain("Escalate")), **_element("action", _option("config")),
              **_element("value", {"type": "multi_static_select",
                                   "selected_options": [{"value": stand_in}]})}
    with _slack():
        await handlers.handle_view_submission(app, AsyncMock(), _body(
            fields.encode_meta(CHANNEL, "default", "buttons", 0, extra={"h": fields.NEW_ROW}),
            callback_id=views.VIEW_BUTTON_ROW, values=values))
    assert configs["default"]["buttons"][0]["value"] == long_name


@pytest.mark.asyncio
async def test_a_stand_in_for_a_rule_that_is_gone_is_refused_not_saved():
    app = _app()
    configs = _seed()
    stand_in = fields.option_value("g" * 200)
    fields._long_option_values.clear()
    values = {**_element("label", _plain("Escalate")), **_element("action", _option("config")),
              **_element("value", {"type": "multi_static_select",
                                   "selected_options": [{"value": stand_in}]})}
    ack = AsyncMock()
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "buttons", 0, extra={"h": fields.NEW_ROW}),
            callback_id=views.VIEW_BUTTON_ROW, values=values))
    assert ack.await_args.kwargs["response_action"] == "errors"
    assert configs["default"].get("buttons") in (None, [])


@pytest.mark.asyncio
async def test_a_redraw_after_a_restart_moves_past_the_forms_own_revision():
    app = _app()
    _seed()
    meta = fields.encode_meta(CHANNEL, "default", "trigger", extra={"r": 7})
    with _slack():
        await handlers.handle_action(app, _body(meta, values=_element("trigger", _option("cron"))),
                                     _action("hutbot_cfg:render:trigger:r7"))
    redrawn = app.client.views_update.await_args.kwargs["view"]
    assert fields.decode_meta(redrawn["private_metadata"])["revision"] > 7


@pytest.mark.asyncio
async def test_a_button_text_too_long_to_show_survives_a_save_of_its_row():
    app = _app()
    long_text = "x" * 3500
    configs = _seed({"default": {**copy.deepcopy(DEFAULT_CONFIG),
                                 "buttons": [{"label": "Ack", "action": "ack", "value": long_text}]}})
    row_form = views.button_row_view(handlers._meta(), CHANNEL, "default", 0,
                                     configs["default"]["buttons"][0])
    assert block_id("value") not in views.view_block_ids(row_form)
    values = {**_element("label", _plain("Acknowledge")), **_element("action", _option("ack"))}
    with _slack():
        await handlers.handle_view_submission(app, AsyncMock(), _body(
            row_form["private_metadata"], callback_id=views.VIEW_BUTTON_ROW, values=values))
    assert configs["default"]["buttons"][0] == {"label": "Acknowledge", "action": "ack",
                                                "value": long_text}


@pytest.mark.asyncio
async def test_more_channels_than_a_select_holds_are_searched_instead():
    channels = [{"id": f"C{i:05}", "name": f"team-{i:03}"} for i in range(130)]
    view = views.home_view(handlers._meta(), "C00120", channels, {})
    picker = view["blocks"][1]["elements"][0]
    assert picker["type"] == "external_select"
    assert picker["initial_option"]["value"] == "C00120"

    ack = AsyncMock()
    with _slack(), patch('hutbot.webui_backend.list_user_config_channels',
                         new=AsyncMock(return_value=channels)):
        await handlers.handle_options(_app(), ack, {"action_id": picker["action_id"],
                                                    "value": "team-12", "user": {"id": USER}})
    values = [option["value"] for option in ack.await_args.kwargs["options"]]
    assert "C00125" in values and "C00001" not in values

    app = _app()
    _seed()
    with _slack(), patch('hutbot.webui_backend.list_user_config_channels',
                         new=AsyncMock(return_value=[{"id": CHANNEL, "name": "general"}])):
        await handlers.handle_action(app, _home_body(), {"action_id": picker["action_id"],
                                                         "selected_option": {"value": CHANNEL}})
    assert hutbot.state.home_tab_channel[USER] == CHANNEL


@pytest.mark.asyncio
async def test_a_refused_condition_mode_change_says_why():
    app = _app()
    configs = _seed()
    with _slack(), patch('hutbot.webui_backend.ui_apply_config',
                         new=AsyncMock(return_value=(False, {"calendar_builtin": "Unknown calendar."}))):
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "conditions")),
            {"action_id": "hutbot_cfg:field:conditions_mode", "selected_option": {"value": "any"}})
    assert "Unknown calendar." in json.dumps(app.client.views_push.await_args.kwargs["view"])


@pytest.mark.asyncio
async def test_a_redrawn_row_form_still_leaves_out_a_text_too_long_to_show():
    app = _app()
    long_text = "x" * 3500
    configs = _seed({"default": {**copy.deepcopy(DEFAULT_CONFIG),
                                 "buttons": [{"label": "Ack", "action": "ack", "value": long_text}]}})
    row_form = views.button_row_view(handlers._meta(), CHANNEL, "default", 0,
                                     configs["default"]["buttons"][0])
    values = {**_element("label", _plain("Ack")), **_element("action", _option("ack"))}
    with _slack():
        await handlers.handle_action(app, _body(row_form["private_metadata"], values=values),
                                     _action("hutbot_cfg:variables"))
    assert "value" not in [fields.field_of(key) for key in views.view_block_ids(_redrawn(app))]


@pytest.mark.asyncio
async def test_only_these_teams_with_no_team_is_refused_rather_than_saved_as_everyone():
    app = _app()
    configs = _seed()
    ack = AsyncMock()
    values = {**_element(fields.BLOCK_TEAM_MODE, _option(fields.TEAM_MODE_ONLY)),
              **_element("included_teams", {"type": "multi_external_select", "selected_options": []})}
    with _slack():
        await handlers.handle_view_submission(app, ack, _body(
            fields.encode_meta(CHANNEL, "default", "filters"), callback_id=views.VIEW_SECTION,
            values=values))
    assert ack.await_args.kwargs["response_action"] == "errors"
    assert block_id("included_teams") in ack.await_args.kwargs["errors"]


@pytest.mark.asyncio
async def test_a_slow_condition_mode_change_does_not_leave_the_loading_view_up():
    app = _app()
    _seed()
    app.client.views_push.return_value = {"view": {"id": "VLOAD"}}
    with _slack(), _slow_access(), patch.object(handlers, '_TRIGGER_DEADLINE_SECONDS', 0.01):
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "conditions")),
            {"action_id": "hutbot_cfg:field:conditions_mode", "selected_option": {"value": "any"}})
    held = [call.kwargs for call in app.client.views_update.await_args_list
            if call.kwargs["view_id"] == "VLOAD"]
    assert held and held[-1]["view"]["title"]["text"] != "Loading…"


@pytest.mark.asyncio
async def test_a_variable_that_would_overflow_the_field_is_not_inserted_and_the_draft_stays():
    app = _app()
    _seed()
    draft = "x" * 2995
    values = {**_element("action", _option(ACTION_REPLY)),
              **_element("reply_message", _plain(draft)),
              **_pick("reply_message", "message")}
    with _slack():
        await handlers.handle_action(
            app, _body(fields.encode_meta(CHANNEL, "default", "message"), values=values),
            _action("hutbot_cfg:render:reply_message:pick"))
    element = [block["element"] for block in _redrawn(app)["blocks"]
               if fields.field_of(block.get("block_id", "")) == "reply_message"][0]
    assert element["initial_value"] == draft


@pytest.mark.asyncio
async def test_a_button_running_more_rules_than_a_select_shows_keeps_them_on_save():
    app = _app()
    many = ", ".join(f"r{i:03}" for i in range(120))
    configs = _seed({"default": {**copy.deepcopy(DEFAULT_CONFIG),
                                 "buttons": [{"label": "All", "action": "config", "value": many}]}})
    row_form = views.button_row_view(handlers._meta(), CHANNEL, "default", 0,
                                     configs["default"]["buttons"][0])
    assert block_id("value") not in views.view_block_ids(row_form)
    assert "120 rules" in json.dumps(row_form)
    stored = copy.deepcopy(configs["default"]["buttons"][0])
    row = handlers._with_unshown_long_text(
        {"label": "All", "action": "config", "value": ""}, {}, CHANNEL, "default", "buttons", 0,
        fields.decode_meta(row_form["private_metadata"])["fingerprint"])
    assert row["value"] == stored["value"]


@pytest.mark.asyncio
async def test_redrawn_trigger_saves_current_inputs_and_maps_errors_to_visible_blocks():
    app = _app()
    configs = _seed()
    with _slack():
        await handlers.handle_action(app, _body(fields.encode_meta(CHANNEL, "default", "trigger"),
                                               values=_element("trigger", _option("cron"))),
                                    _action("hutbot_cfg:render:trigger"))
        form = _redrawn(app)
        inputs = {fields.field_of(b["block_id"]): b for b in form["blocks"] if b["type"] == "input"}
        assert inputs["trigger"]["block_id"] != block_id("trigger")
        values = {**_element("trigger", _option("message")), **_element("wait_time", _plain("3"))}
        for field, payload in [("trigger", _option("cron")), ("cron", _plain("invalid"))]:
            block = inputs[field]
            values[block["block_id"]] = {block["element"]["action_id"]: payload}
        body = _body(form["private_metadata"], values=values, callback_id=views.VIEW_SECTION)
        body["view"]["blocks"] = form["blocks"]
        ack = AsyncMock()
        await handlers.handle_view_submission(app, ack, body)
        assert inputs["cron"]["block_id"] in ack.await_args.kwargs["errors"]
        values[inputs["cron"]["block_id"]][inputs["cron"]["element"]["action_id"]] = _plain("7 5 * * 2")
        await handlers.handle_view_submission(app, AsyncMock(), body)
    assert configs["default"]["trigger"] == "cron"
    assert configs["default"]["cron"] == "7 5 * * 2"
    assert configs["default"]["wait_time"] == DEFAULT_CONFIG["wait_time"]


@pytest.mark.asyncio
async def test_switching_escalation_kind_drops_the_old_button_target():
    app = _app()
    configs = _seed()
    configs["default"].update(escalation_kind="button", escalation_target="Ack", escalation_timeout=60)
    values = {**_element("escalation_kind", _option("config")),
              **_element("escalation_target", _option("Ack"))}
    with _slack():
        await handlers.handle_action(app, _body(fields.encode_meta(CHANNEL, "default", "escalation"),
                                               values=values),
                                     _action("hutbot_cfg:render:escalation_kind"))
    target = next(b["element"] for b in _redrawn(app)["blocks"]
                  if fields.field_of(b.get("block_id", "")) == "escalation_target")
    assert "initial_options" not in target
    assert "Ack" not in [o["value"] for o in target["options"]]


def test_redraw_reads_only_the_displayed_inputs_and_the_latest_dispatch():
    # The old field action may still be in Slack state under the same block (old clients).
    # A variable selection arrives in actions before it appears in the state snapshot.
    text, picker = block_id("reply_message"), block_id("reply_message:pick")
    view = {"blocks": [
        {"type": "input", "block_id": text, "element": {"action_id": "text:r2"}},
        {"type": "input", "block_id": picker, "element": {"action_id": "pick:r2"}},
    ], "state": {"values": {
        text: {"text:r1": _plain("obsolete"), "text:r2": _plain("QA draft")},
        picker: {"pick:r2": _option(None)},
        block_id("action_target"): {"obsolete": _plain("old target")},
    }}}
    event = {"action_id": "pick:r2", "block_id": picker, **_option("config")}
    values = handlers._values(view, event)
    assert handlers._with_variable_inserted(values, fields.read_section_values(values, "message")) == {
        "reply_message": "QA draft {{config}}"}


@pytest.mark.asyncio
async def test_nested_row_save_refreshes_both_list_and_root_summary():
    app = _app()
    _seed()
    form = {"previous_view_id": "VLIST", "root_view_id": "VHUB"}
    await handlers._pop_to(app, AsyncMock(), form, handlers._list_view(CHANNEL, "default", "buttons"))
    updates = [call.kwargs for call in app.client.views_update.await_args_list]
    assert [update["view_id"] for update in updates] == ["VLIST", "VHUB"]
    assert updates[-1]["view"]["title"]["text"] == "Rule"


@pytest.mark.asyncio
@pytest.mark.parametrize("error,expected_errors", [("not_found", 0), ("internal_error", 1)])
async def test_nested_save_refreshes_hub_even_if_list_refresh_fails(error, expected_errors):
    app = _app()
    _seed()
    app.client.views_update.side_effect = [SlackApiError("list refresh failed", {"error": error}), {}]
    form = {"previous_view_id": "VLIST", "root_view_id": "VHUB"}
    with patch.object(handlers, "log_error") as logged:
        await handlers._pop_to(app, AsyncMock(), form, handlers._list_view(CHANNEL, "default", "conditions"))
    assert [call.kwargs["view_id"] for call in app.client.views_update.await_args_list] == ["VLIST", "VHUB"]
    assert logged.call_count == expected_errors
