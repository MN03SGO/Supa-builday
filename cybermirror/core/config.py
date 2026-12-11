"""Bounded, declarative configuration for built-in inspectors."""
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, ValidationError
import yaml
from yaml.tokens import AliasToken, AnchorToken

MAX_CONFIG_BYTES = 16 * 1024


class WebSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    timeout_seconds: float = Field(default=5.0, ge=1, le=60, strict=True)


class SystemSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    timeout_seconds: float = Field(default=8.0, ge=1, le=60, strict=True)


class AppConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int = Field(default=1, ge=1, le=1, strict=True)
    web: WebSettings = Field(default_factory=WebSettings)
    system: SystemSettings = Field(default_factory=SystemSettings)


class ConfigError(ValueError):
    """A safe-to-display configuration error."""


class UniqueSafeLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in mapping:
                raise ConfigError("Configuration keys must be unique strings")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def load_config(path: Path) -> AppConfig:
    try:
        with path.open("rb") as stream:
            content = stream.read(MAX_CONFIG_BYTES + 1)
        if len(content) > MAX_CONFIG_BYTES:
            raise ConfigError("Configuration exceeds 16 KiB")
        text = content.decode("utf-8")
        if any(isinstance(token, (AliasToken, AnchorToken)) for token in yaml.scan(text)):
            raise ConfigError("YAML anchors and aliases are not supported")
        parsed = yaml.load(text, Loader=UniqueSafeLoader)
        if not isinstance(parsed, dict):
            raise ConfigError("Configuration must be a YAML mapping")
        return AppConfig.model_validate(parsed)
    except ConfigError:
        raise
    except ValidationError as exc:
        fields = sorted({".".join(str(part) for part in item["loc"]) for item in exc.errors()})
        raise ConfigError(f"Invalid configuration fields: {', '.join(fields)}") from exc
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise ConfigError("Could not read valid UTF-8 YAML configuration") from exc
