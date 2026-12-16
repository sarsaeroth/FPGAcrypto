"""gem5 RISC-V SE-mode system for the PQC software baseline (beads fpga-474, fpga-9jm).

Runs a static RV64GC binary on one core with private L1 (32 KiB I + 32 KiB D) and L2
(256 KiB) caches and DDR3-1600. The program reads rdcycle/rdinstret itself, so it reports
simulated core cycles for exactly the code it brackets.

    gem5/build/RISCV/gem5.opt configs/riscv_se.py [--cpu minor|timing|o3] [--clock 1GHz] \
        <binary> [args...]

The default CPU is MinorCPU (in-order, pipelined): the class of core a RISC-V ISE would
most plausibly extend. TimingSimpleCPU is one instruction per cycle plus memory stalls.

--ise same|own runs a binary built for the PQC instruction-set extension (sw/pqc/ise.h,
beads fpga-q3u) on gem5 patched with patches/gem5-pqc-ise.patch. The Keccak and NTT units
become MinorCPU functional units whose latency and issue interval come from
results/hw_latency.json (make synth_report) under the chosen coupling model; --ise-set picks
the NTT cores' modulus (mlkem or mldsa), --ise-lanes the polynomial unit's butterflies per
cycle (1, 2 or 4: core ntt_poly_<set>, ntt_poly2_<set>, ntt_poly4_<set>), --ise-aes the AES
core behind the AES block unit (aes.wr / aes.enc / aes.rd; beads fpga-mu9), --ise-keccak the Keccak
unit's core (keccak_dup: duplicated, a mismatch zeroes the state and sets the error flag that
kc.rd reads as lane 25; beads fpga-3qk.7); the pointwise multiplication unit (pw.mul, beads
fpga-6n1.4) is core pwm_<set>. Moving a Keccak lane or an NTT coefficient pair takes one cycle
of the unit's clock. Only MinorCPU is allowed: the simple CPUs ignore functional-unit latency,
and O3 would execute the Keccak unit's hidden-state instructions out of order.

--mmio (with --ise same|own for the clock model; beads fpga-3qk.8) adds the same units as one
memory-mapped device instead (gem5 PqcMmio, register map in src/dev/riscv/pqc_mmio.hh), for
binaries built with -DPQC_ISE_MMIO: on the system bus at physical MMIO_PA, uncacheable (the
cores' PMA), mapped into the process at virtual MMIO_VA (sw/pqc/ise.h ISE_MMIO_VA). Every
register access takes the path through L1, L2 and the memory bus plus --mmio-latency at the
device; operations take the unit latencies from results/hw_latency.json, a whole pointwise
polynomial (n - 1) issue intervals plus the pipeline latency.

--div early-out replaces MinorCPU's fixed 9-cycle integer divider with an early-terminating one
(beads fpga-3qk.6), as on many real cores: 3 cycles plus one per quotient bit, i.e. plus
max(0, ceil(log2 rs1) - ceil(log2 rs2) + 1) on the unsigned register values. The extra cycles
are a MinorFUTiming extraCommitLatExpr over the source registers (as gem5's ARM HPI model does
for SDIV). MinorCPU would still issue the divide's dependents on its static estimate and absorb
the extra cycles, so the gem5 patch marks such an instruction's destinations unpredictable
until it commits. This is what makes the pre-KyberSlash reference's division by q leak
(sw/sca/kyberslash.c).
"""
import argparse
import json
import os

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
parser.add_argument("--ise", choices=["none", "same", "own"], default="none")
parser.add_argument("--ise-set", choices=["mlkem", "mldsa"], help="which modulus the NTT units are built for")
parser.add_argument("--ise-lanes", type=int, choices=[1, 2, 4], default=1,
                    help="butterflies per cycle in the polynomial NTT unit (designs/ntt_poly.v LANES)")
parser.add_argument("--ise-aes", default="aes_basic",
                    help="RTL core behind the AES block unit (aes_basic, aes_mask, aes_hiding, aes_fault)")
parser.add_argument("--ise-keccak", default="keccak", choices=["keccak", "keccak_dup"],
                    help="RTL core behind the Keccak unit (keccak_dup: duplicated and compared, error flag)")
parser.add_argument("--hw-latency", default="results/hw_latency.json")
parser.add_argument("--mmio", action="store_true", help="add the memory-mapped accelerator (needs --ise same|own)")
parser.add_argument("--mmio-latency", default="10ns", help="device response latency per register access")
parser.add_argument("--div", choices=["fixed", "early-out"], default="fixed",
                    help="integer divider: gem5's fixed 9 cycles, or early-out (data-dependent)")
parser.add_argument("binary")
parser.add_argument("args", nargs=argparse.REMAINDER)
args = parser.parse_args()

# The AES block unit's functional model follows its core (aes_fault: two lanes, compared)
os.environ["FPGACRYPTO_AES_CORE"] = args.ise_aes
os.environ["FPGACRYPTO_KECCAK_CORE"] = args.ise_keccak
if args.div != "fixed" and args.cpu != "minor":
    parser.error("--div needs --cpu minor")
if args.mmio and args.ise == "none":
    parser.error("--mmio needs --ise same|own (the unit latencies' clock model)")
if args.ise != "none":
    if args.cpu != "minor":
        parser.error("--ise needs --cpu minor")
    if not args.ise_set:
        args.ise_set = "mlkem"  # AES-only programs do not use the NTT units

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
units = []
if args.ise != "none" or args.div != "fixed":
    from m5.objects import MinorFU, MinorFUPool, MinorFUTiming
    from m5.objects.BaseMinorCPU import (
        MinorDefaultFloatSimdFU,
        MinorDefaultIntDivFU,
        MinorDefaultIntFU,
        MinorDefaultIntMulFU,
        MinorDefaultMemFU,
        MinorDefaultMiscFU,
        MinorDefaultPredFU,
        minorMakeOpClassSet,
    )
    from m5.objects.TimingExpr import (
        TimingExprBin,
        TimingExprIf,
        TimingExprLiteral,
        TimingExprSrcReg,
        TimingExprUn,
    )

    from m5.util.convert import toFrequency

    if args.div == "early-out":
        def bits(i):
            return TimingExprUn(op="timingExprSizeInBits", arg=TimingExprSrcReg(index=i))
        quotient_bits = TimingExprIf(
            cond=TimingExprBin(op="timingExprULessThan", left=TimingExprSrcReg(index=0),
                               right=TimingExprSrcReg(index=1)),
            trueExpr=TimingExprLiteral(value=0),
            falseExpr=TimingExprBin(op="timingExprSub", left=TimingExprBin(
                op="timingExprAdd", left=bits(0), right=TimingExprLiteral(value=1)), right=bits(1)))
        div_fu = MinorFU(opClasses=minorMakeOpClassSet(["IntDiv"]), opLat=3, issueLat=3,
                         timings=[MinorFUTiming(description="early-out div", mask=0, match=0, srcRegsRelativeLats=[],
                                                extraCommitLatExpr=quotient_bits)])
        print("divider: early-out, 3 cycles + 1 per quotient bit")
    else:
        div_fu = MinorDefaultIntDivFU()
if args.ise != "none":
    with open(args.hw_latency) as f:
        hw = json.load(f)
    # The own-clock numbers are CPU cycles at the clock synth_report.py was given.
    if abs(toFrequency(args.clock) - hw["cpu_mhz"] * 1e6) > 1:
        parser.error(f"{args.hw_latency} is for a {hw['cpu_mhz']} MHz CPU, not {args.clock}")
    poly = "ntt_poly" + ("" if args.ise_lanes == 1 else str(args.ise_lanes)) + "_" + args.ise_set
    # (op class, core, which cost): the operation itself, or one transfer through the core's
    # host port (io: a Keccak lane, an NTT coefficient pair), which takes one core cycle
    for op_class, core, what in (
        ("PqcKeccak", args.ise_keccak, "op"),
        ("PqcKeccakIo", args.ise_keccak, "io"),
        ("PqcNtt", "ntt_" + args.ise_set, "op"),
        ("PqcNttPoly", poly, "op"),
        ("PqcNttPolyIo", poly, "io"),
        ("PqcPwm", "pwm_" + args.ise_set, "op"),
        ("AesUnit", args.ise_aes, "op"),
        ("AesUnitIo", args.ise_aes, "io"),
    ):
        t = hw["units"][core][args.ise + "_clock"]
        lat, iss = (t["latency"], t["issue"]) if what == "op" else (t["io"], t["io"])
        units.append(MinorFU(opClasses=minorMakeOpClassSet([op_class]), opLat=lat, issueLat=iss))
        print(f"ISE {op_class} <- {core} {what} ({args.ise} clock): latency {lat}, issue {iss}")
if args.ise != "none" or args.div != "fixed":
    for core in board.get_processor().get_cores():
        # MinorDefaultFUPool's units (with the chosen divider), plus the accelerators
        core.core.executeFuncUnits = MinorFUPool(funcUnits=[
            MinorDefaultIntFU(), MinorDefaultIntFU(), MinorDefaultIntMulFU(), div_fu,
            MinorDefaultFloatSimdFU(), MinorDefaultPredFU(), MinorDefaultMemFU(), MinorDefaultMiscFU(),
        ] + units)
MMIO_PA, MMIO_VA, MMIO_SIZE = 0x40000000, 0x200000000, 0x4000
if args.mmio:
    from m5.objects import AddrRange, PqcMmio

    def unit(core):
        return hw["units"][core][args.ise + "_clock"]

    board.pqc_mmio = PqcMmio(
        pio_addr=MMIO_PA, pio_latency=args.mmio_latency,
        keccak_latency=unit(args.ise_keccak)["latency"], np_latency=unit(poly)["latency"],
        pw_latency=unit("pwm_" + args.ise_set)["latency"], pw_issue=unit("pwm_" + args.ise_set)["issue"],
        aes_latency=unit(args.ise_aes)["latency"])
    board.pqc_mmio.pio = board.get_cache_hierarchy().membus.mem_side_ports
    for core in board.get_processor().get_cores():
        core.core.mmu.pma_checker.uncacheable = [AddrRange(MMIO_PA, size=MMIO_SIZE)]
    print(f"MMIO device at {MMIO_PA:#x} (process {MMIO_VA:#x}), {args.mmio_latency} per access")
simulator = Simulator(board=board)
if args.mmio:
    simulator._instantiate()
    for core in board.get_processor().get_cores():
        for process in core.core.workload:
            process.map(MMIO_VA, MMIO_PA, MMIO_SIZE, False)
simulator.run()
