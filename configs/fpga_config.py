import m5
import sys
import argparse
from m5.objects import *

# Parse command-line arguments
parser = argparse.ArgumentParser(description='FPGA-like gem5 SE-mode configuration')
parser.add_argument('binary', help='Path to the compiled Verilator binary')
parser.add_argument('--cpu-clock', default='200MHz',
                    help='CPU clock frequency (default: 200MHz, typical mid-range FPGA)')
args = parser.parse_args()

# System setup
system = System()
system.clk_domain = SrcClockDomain(clock=args.cpu_clock,
                                    voltage_domain=VoltageDomain())
system.mem_mode = 'timing'
system.mem_ranges = [AddrRange('512MB')]

# CPU: TimingSimpleCPU models in-order execution
system.cpu = TimingSimpleCPU()

# Memory bus
system.membus = SystemXBar()

# Connect CPU cache ports directly to memory bus
system.cpu.icache_port = system.membus.cpu_side_ports
system.cpu.dcache_port = system.membus.cpu_side_ports

# Memory controller: DDR3 attached to FPGA
system.mem_ctrl = MemCtrl()
system.mem_ctrl.dram = DDR3_1600_8x8()
system.mem_ctrl.dram.range = system.mem_ranges[0]
system.mem_ctrl.port = system.membus.mem_side_ports

# Workload setup
system.workload = SEWorkload.init_compatible(args.binary)
process = Process(cmd=[args.binary])
system.cpu.workload = process
system.cpu.createThreads()
system.cpu.createInterruptController()
system.cpu.interrupts[0].pio = system.membus.mem_side_ports
system.cpu.interrupts[0].int_requestor = system.membus.cpu_side_ports
system.cpu.interrupts[0].int_responder = system.membus.mem_side_ports

system.system_port = system.membus.cpu_side_ports

# Instantiate and simulate
root = Root(full_system=False, system=system)
m5.instantiate()

print(f"Beginning gem5 simulation ({args.cpu_clock})...")
exit_event = m5.simulate()

print(f"Simulated ticks: {m5.curTick()}")
print(f"Simulated seconds: {m5.curTick() / 1e12:.9f}s")
print(f"Exit cause: {exit_event.getCause()}")
