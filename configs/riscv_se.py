"""gem5 RISC-V SE-mode system for the PQC software baseline (beads fpga-474, fpga-9jm).

Runs a static RV64GC binary on one core with private L1 (32 KiB I + 32 KiB D) and L2
(256 KiB) caches and DDR3-1600. The program reads rdcycle/rdinstret itself, so it reports
simulated core cycles for exactly the code it brackets.

    gem5/build/RISCV/gem5.opt configs/riscv_se.py [--cpu minor|timing|o3] [--clock 1GHz] \
        <binary> [args...]

The default CPU is MinorCPU (in-order, pipelined): the class of core a RISC-V ISE would
most plausibly extend. TimingSimpleCPU is one instruction per cycle plus memory stalls.
"""
import argparse

from gem5.components.boards.simple_board import SimpleBoard
from gem5.components.cachehierarchies.classic.private_l1_private_l2_cache_hierarchy import (
    PrivateL1PrivateL2CacheHierarchy,
)
from gem5.components.memory import SingleChannelDDR3_1600
from gem5.components.processors.cpu_types import CPUTypes
from gem5.components.processors.simple_processor import SimpleProcessor
from gem5.isas import ISA
from gem5.resources.resource import BinaryResource
from gem5.simulate.simulator import Simulator

CPUS = {"minor": CPUTypes.MINOR, "timing": CPUTypes.TIMING, "o3": CPUTypes.O3}

parser = argparse.ArgumentParser()
parser.add_argument("--cpu", choices=sorted(CPUS), default="minor")
parser.add_argument("--clock", default="1GHz")
parser.add_argument("binary")
parser.add_argument("args", nargs=argparse.REMAINDER)
args = parser.parse_args()

board = SimpleBoard(
    clk_freq=args.clock,
    processor=SimpleProcessor(cpu_type=CPUS[args.cpu], isa=ISA.RISCV, num_cores=1, clk_freq=args.clock),
    memory=SingleChannelDDR3_1600(size="512MiB"),
    cache_hierarchy=PrivateL1PrivateL2CacheHierarchy(l1d_size="32KiB", l1i_size="32KiB", l2_size="256KiB"),
)
board.set_se_binary_workload(BinaryResource(local_path=args.binary), arguments=args.args)
# Static glibc refuses to start ("FATAL: kernel too old") on gem5's default uname release (5.1.0).
for core in board.get_processor().get_cores():
    for process in core.core.workload:
        process.release = "6.8.0"
Simulator(board=board).run()
