from __future__ import annotations

from typing import TYPE_CHECKING

from PySide6.QtCore import QObject, Signal

from angrmanagement.data.analysis_options import AnalysesConfiguration
from angrmanagement.data.jobs import (
    APIDeobfuscationConfiguration,
    APIDeobfuscationJob,
    CallingConventionRecoveryConfiguration,
    CallingConventionRecoveryJob,
    CFGAnalysisConfiguration,
    CFGGenerationJob,
    CodeTaggingConfiguration,
    CodeTaggingJob,
    FlirtAnalysisConfiguration,
    FlirtSignatureRecognitionJob,
    GoGlobalsRecoveryConfiguration,
    GoGlobalsRecoveryJob,
    Job,
    OverviewConfiguration,
    PrototypeFindingJob,
    RustSymbolRecoveryConfiguration,
    RustSymbolRecoveryJob,
    RustTypeDBLoaderConfiguration,
    RustTypeDBLoaderJob,
    StringDeobfuscationConfiguration,
    StringDeobfuscationJob,
    VariableRecoveryConfiguration,
    VariableRecoveryJob,
)
from angrmanagement.utils.memory import release_freed_heap

if TYPE_CHECKING:
    from collections.abc import Iterator


class AnalysisManager(QObject):
    """
    Manager of analyses.
    """

    cfg_generated = Signal()
    cc_recovered = Signal(object)
    functions_tagged = Signal()
    variable_recovered = Signal(object)

    def __init__(self, workspace):
        super().__init__()
        self.workspace = workspace

    def get_default_analyses_configuration(self) -> AnalysesConfiguration:
        return AnalysesConfiguration(
            [
                a(self.workspace.main_instance)
                for a in [
                    OverviewConfiguration,
                    CFGAnalysisConfiguration,
                    APIDeobfuscationConfiguration,
                    StringDeobfuscationConfiguration,
                    FlirtAnalysisConfiguration,
                    CodeTaggingConfiguration,
                    CallingConventionRecoveryConfiguration,
                    RustSymbolRecoveryConfiguration,
                    RustTypeDBLoaderConfiguration,
                    GoGlobalsRecoveryConfiguration,
                    VariableRecoveryConfiguration,
                ]
            ]
        )

    def _schedule_job(self, job: Job):
        self.workspace.job_manager.add_job(job)

    def run_analysis(self) -> None:
        instance = self.workspace.main_instance
        conf = instance.analysis_configuration

        if conf["cfg"].enabled:
            job = CFGGenerationJob(
                instance,
                on_finish=self._cfg_generated_steps,
                on_cfb_available=self._on_cfg_recovery_started,
                **conf["cfg"].to_dict(),
            )
            self._schedule_job(job)

        if conf["flirt"].enabled:
            self._schedule_job(FlirtSignatureRecognitionJob(instance))
            self._schedule_job(PrototypeFindingJob(instance))

        if conf["api_deobfuscation"].enabled:
            self._schedule_job(APIDeobfuscationJob(instance))

        if conf["string_deobfuscation"].enabled:
            self._schedule_job(StringDeobfuscationJob(instance))

        if conf["code_tagging"].enabled:
            self._schedule_job(CodeTaggingJob(instance, on_finish=self._on_functions_tagged))

        if conf["cca"].enabled:
            job = CallingConventionRecoveryJob(instance, **conf["cca"].to_dict(), on_cc_recovered=self._on_cc_recovered)

            # prioritize the current function in display
            disassembly_view = self.workspace.view_manager.first_view_in_category("disassembly")
            if disassembly_view is not None and not disassembly_view.function.am_none:
                job.prioritize_function(disassembly_view.function.addr)

            self._schedule_job(job)

        if conf["rust_symbol_recovery"].enabled:
            self._schedule_job(RustSymbolRecoveryJob(instance))

        if conf["rust_typedb_loader"].enabled:
            self._schedule_job(RustTypeDBLoaderJob(instance))

        if conf["go_globals_recovery"].enabled:
            self._schedule_job(GoGlobalsRecoveryJob(instance))

        if conf["varec"].enabled:
            job = VariableRecoveryJob(
                instance, **conf["varec"].to_dict(), on_variable_recovered=self._on_variable_recovered
            )

            # prioritize the current function in display
            disassembly_view = self.workspace.view_manager.first_view_in_category("disassembly")
            if disassembly_view is not None and not disassembly_view.function.am_none:
                job.prioritize_function(disassembly_view.function.addr)

            self._schedule_job(job)

    def generate_cfg(self, cfg_args=None) -> None:
        job = CFGGenerationJob(
            self.workspace.main_instance,
            on_finish=self._cfg_generated_steps,
            on_cfb_available=self._on_cfg_recovery_started,
            **(cfg_args or {}),
        )
        self._schedule_job(job)

    def _on_cfg_recovery_started(self, cfb) -> None:
        self.workspace.on_cfg_recovery_started(cfb)

    def _on_cfg_generated(self, cfg_result) -> None:
        for _ in self._cfg_generated_steps(cfg_result):
            pass

    def _cfg_generated_steps(self, cfg_result) -> Iterator[None]:
        """
        Publish the result of CFG recovery in steps so that the GUI thread can handle other events between two steps.
        """
        cfg, cfb = cfg_result
        instance = self.workspace.main_instance
        instance.cfb = cfb
        instance.cfg = cfg
        yield from instance.cfb.am_event_steps()
        yield from instance.cfg.am_event_steps()
        self.cfg_generated.emit()
        yield
        # CFG recovery freed gigabytes on large binaries that glibc would otherwise keep in the heap
        release_freed_heap()

    def _on_cc_recovered(self, func_addr: int) -> None:
        self.cc_recovered.emit(func_addr)

    def _on_variable_recovered(self, func_addr: int) -> None:
        self.variable_recovered.emit(func_addr)

    def _on_functions_tagged(self, _) -> None:
        self.functions_tagged.emit()
