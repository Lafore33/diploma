from pydantic import BaseModel, Field


class Upgrade(BaseModel):
    package: str = Field(description='the vulnerable package as name@version, e.g. aiohttp@3.9.1')
    to: str | None = Field(description='the version to upgrade to, e.g. 3.14.0')
    blocked_by: list[str] = Field(default_factory=list,
                                  description='packages (name@version) whose version range does not allow that '
                                              'version; empty if nothing blocks it')


class Answer(BaseModel):
    """Fill only the fields the question asks about; leave the others null."""
    response: str = Field(description='the complete answer in plain English, with a short justification')
    affected: bool | None = Field(None, description='for "is X affected by Y?": true or false; '
                                                    'null if it cannot be determined from the information provided')
    applications: list[str] | None = Field(None, description='for "which applications are affected?": every '
                                                             'application as name@version; null if it cannot be '
                                                             'determined, [] only if none are affected')
    upgrades: list[Upgrade] | None = Field(None, description='for "what should it upgrade?": one entry per '
                                                             'vulnerable package')
    workaround: str | None = Field(None, description='for "what workaround / what can it do until then?": '
                                                     'the workaround, or "none" if the advisory gives none')