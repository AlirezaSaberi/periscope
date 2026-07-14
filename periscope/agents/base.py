"""Uniform agent interface: run(task, artifact, modality) -> Trajectory."""
from abc import ABC, abstractmethod
from periscope.types import Artifact, Trajectory


class Agent(ABC):
    name: str = "agent"

    @abstractmethod
    def run(self, task: str, artifact: Artifact, modality: str) -> Trajectory:
        ...
