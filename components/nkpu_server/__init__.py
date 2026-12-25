import esphome.codegen as cg
from esphome import automation
from esphome.components import web_server_base
from esphome.components.web_server_base import CONF_WEB_SERVER_BASE_ID
import esphome.config_validation as cv
from esphome.const import CONF_ID, CONF_PASSWORD, CONF_TRIGGER_ID
from esphome.core import CORE, EsphomeError

CODEOWNERS = ["@Stunkymonkey"]
DEPENDENCIES = ["network"]
AUTO_LOAD = ["web_server_base", "json"]

CONF_NKPU_SERVER_ID = "nkpu_server_id"
CONF_KEY_STORAGE = "key_storage"
CONF_REQUIRE_PASSWORD = "require_password"
CONF_PBKDF2_ITERATIONS = "pbkdf2_iterations"
CONF_ADMIN_TOKEN = "admin_token"
CONF_AUTH_BACKOFF = "auth_backoff"
CONF_MAX_FAILURES = "max_failures"
CONF_LOCKOUT = "lockout"

DEFAULT_PBKDF2_ITERATIONS = 20000

nkpu_server_ns = cg.esphome_ns.namespace("nkpu_server")
NkpuServer = nkpu_server_ns.class_("NkpuServer", cg.Component)
KeyStorage = nkpu_server_ns.enum("KeyStorage", is_class=True)

# Trigger: (C++ class, its variables). They run on the main loop.
TRIGGERS = {
    "on_activate": ("ActivateTrigger", [(cg.bool_, "success")]),
    "on_deactivate": ("DeactivateTrigger", [(cg.std_string, "reason")]),
    "on_state_change": ("StateChangeTrigger", [(cg.std_string, "state")]),
    "on_unlock": ("UnlockTrigger", [(cg.std_string, "client"), (cg.bool_, "success")]),
    "on_auth_failure": ("AuthFailureTrigger", [(cg.std_string, "path")]),
    "on_rejected": ("RejectedTrigger", [(cg.std_string, "client"), (cg.std_string, "reason")]),
}
TRIGGER_CLASSES = {
    name: nkpu_server_ns.class_(cls, automation.Trigger.template(*(t for t, _ in args)))
    for name, (cls, args) in TRIGGERS.items()
}

ActivateAction = nkpu_server_ns.class_("ActivateAction", automation.Action)
DeactivateAction = nkpu_server_ns.class_("DeactivateAction", automation.Action)
WipeAction = nkpu_server_ns.class_("WipeAction", automation.Action)
IsActiveCondition = nkpu_server_ns.class_("IsActiveCondition", automation.Condition)
IsLockedCondition = nkpu_server_ns.class_("IsLockedCondition", automation.Condition)
IsProvisionedCondition = nkpu_server_ns.class_("IsProvisionedCondition", automation.Condition)

KEY_STORAGES = {
    "ram": KeyStorage.RAM,
    "nvs": KeyStorage.NVS,
}

def _validate(config):
    if config.get(CONF_REQUIRE_PASSWORD) and config[CONF_KEY_STORAGE] != "nvs":
        raise cv.Invalid(
            f"{CONF_REQUIRE_PASSWORD} needs {CONF_KEY_STORAGE}: nvs",
            path=[CONF_REQUIRE_PASSWORD],
        )
    if CONF_PBKDF2_ITERATIONS in config and not config.get(CONF_REQUIRE_PASSWORD):
        raise cv.Invalid(
            f"{CONF_PBKDF2_ITERATIONS} needs {CONF_REQUIRE_PASSWORD}: true",
            path=[CONF_PBKDF2_ITERATIONS],
        )

    return config


CONFIG_SCHEMA = cv.All(
    cv.Schema(
        {
            cv.GenerateID(): cv.declare_id(NkpuServer),
            cv.GenerateID(CONF_WEB_SERVER_BASE_ID): cv.use_id(
                web_server_base.WebServerBase
            ),
            cv.Required(CONF_KEY_STORAGE): cv.one_of(*KEY_STORAGES, lower=True),
            cv.Optional(CONF_REQUIRE_PASSWORD): cv.boolean,
            cv.Optional(CONF_PBKDF2_ITERATIONS): cv.int_range(min=1, max=10000000),
            # Redacted in `esphome config` output and masked by frontends.
            cv.Optional(CONF_ADMIN_TOKEN): cv.sensitive(
                cv.All(cv.string_strict, cv.Length(min=1))
            ),
            cv.Optional(CONF_AUTH_BACKOFF, default={}): cv.Schema(
                {
                    cv.Optional(CONF_MAX_FAILURES, default=5): cv.int_range(
                        min=1, max=255
                    ),
                    cv.Optional(
                        CONF_LOCKOUT, default="5min"
                    ): cv.positive_time_period_milliseconds,
                }
            ),
            **{
                cv.Optional(name): automation.validate_automation(
                    {cv.GenerateID(CONF_TRIGGER_ID): cv.declare_id(cls)}
                )
                for name, cls in TRIGGER_CLASSES.items()
            },
        }
    ).extend(cv.COMPONENT_SCHEMA),
    cv.only_on_esp32,
    _validate,
)


async def to_code(config):
    base = await cg.get_variable(config[CONF_WEB_SERVER_BASE_ID])
    var = cg.new_Pvariable(config[CONF_ID], base)
    await cg.register_component(var, config)

    cg.add(var.set_key_storage(KEY_STORAGES[config[CONF_KEY_STORAGE]]))
    if config.get(CONF_REQUIRE_PASSWORD):
        cg.add(var.set_require_password(True))
        cg.add(
            var.set_pbkdf2_iterations(
                config.get(CONF_PBKDF2_ITERATIONS, DEFAULT_PBKDF2_ITERATIONS)
            )
        )
    if CONF_ADMIN_TOKEN in config:
        cg.add(var.set_admin_token(config[CONF_ADMIN_TOKEN]))
    backoff = config[CONF_AUTH_BACKOFF]
    cg.add(var.set_auth_backoff(backoff[CONF_MAX_FAILURES], backoff[CONF_LOCKOUT]))

    for name, (_, args) in TRIGGERS.items():
        for conf in config.get(name, []):
            trigger = cg.new_Pvariable(conf[CONF_TRIGGER_ID], var)
            await automation.build_automation(trigger, args, conf)


NKPU_SERVER_ID_SCHEMA = automation.maybe_simple_id(
    {cv.GenerateID(): cv.use_id(NkpuServer)}
)


def check_activate_password(has_password, what="nkpu_server.activate", option="a password"):
    """Activation takes a password exactly when the component requires one,
    like /activate. An action's or entity's schema cannot see the component's
    configuration, so this runs in their code generation. One nkpu_server per
    device, so its configuration is CORE.config["nkpu_server"]."""
    server = CORE.config["nkpu_server"]
    if server[CONF_KEY_STORAGE] != "nvs":
        raise EsphomeError(f"{what} needs key_storage: nvs")
    required = server.get(CONF_REQUIRE_PASSWORD, False)
    if required and not has_password:
        raise EsphomeError(f"{what} needs {option}: nkpu_server has require_password")
    if has_password and not required:
        raise EsphomeError(f"{what} takes no {option.removeprefix('a ')}: nkpu_server has no require_password")


@automation.register_action(
    "nkpu_server.activate",
    ActivateAction,
    cv.Schema(
        {
            cv.GenerateID(): cv.use_id(NkpuServer),
            cv.Optional(CONF_PASSWORD): cv.templatable(cv.sensitive(cv.string)),
        }
    ),
    # Returns at once; the activation continues in its own task.
    synchronous=True,
)
async def activate_action_to_code(config, action_id, template_arg, args):
    check_activate_password(CONF_PASSWORD in config)
    parent = await cg.get_variable(config[CONF_ID])
    var = cg.new_Pvariable(action_id, template_arg, parent)
    if CONF_PASSWORD in config:
        password = await cg.templatable(config[CONF_PASSWORD], args, cg.std_string)
        cg.add(var.set_password(password))
    return var


@automation.register_action(
    "nkpu_server.deactivate",
    DeactivateAction,
    NKPU_SERVER_ID_SCHEMA,
    synchronous=True,
)
@automation.register_action(
    "nkpu_server.wipe", WipeAction, NKPU_SERVER_ID_SCHEMA, synchronous=True
)
async def server_action_to_code(config, action_id, template_arg, args):
    parent = await cg.get_variable(config[CONF_ID])
    return cg.new_Pvariable(action_id, template_arg, parent)


@automation.register_condition(
    "nkpu_server.is_active", IsActiveCondition, NKPU_SERVER_ID_SCHEMA
)
@automation.register_condition(
    "nkpu_server.is_locked", IsLockedCondition, NKPU_SERVER_ID_SCHEMA
)
@automation.register_condition(
    "nkpu_server.is_provisioned", IsProvisionedCondition, NKPU_SERVER_ID_SCHEMA
)
async def server_condition_to_code(config, condition_id, template_arg, args):
    parent = await cg.get_variable(config[CONF_ID])
    return cg.new_Pvariable(condition_id, template_arg, parent)