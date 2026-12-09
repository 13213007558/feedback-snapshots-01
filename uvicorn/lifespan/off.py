from __future__ import annotations

from typing import Any

from uvicorn import Config
from uvicorn.lifespan.generations import GenerationRegistry


class LifespanOff:
    def __init__(self, config: Config) -> None:
        self.should_exit = False
        self.generations = GenerationRegistry()
        self.state: dict[str, Any] = self.generations.install({})

    async def startup(self) -> None:
        pass

    async def shutdown(self) -> None:
        self.generations.close_all()
