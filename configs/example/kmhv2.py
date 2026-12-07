import argparse
import os
import sys

import m5
from m5.defines import buildEnv
from m5.objects import *
from m5.util import addToPath, fatal, warn
from m5.util.fdthelper import *
from m5.util.convert import toMemorySize

addToPath('../')
addToPath('../../')

from ruby import Ruby

from common.FSConfig import *
from common.SysPaths import *
from common.Benchmarks import *
from common import Simulation
from common.Caches import *
from common.xiangshan import *
from util.solver.runtime.integration import maybe_handle_solver_runtime

if __name__ == '__m5_main__':

    args = xiangshan_system_init(enable_revelator_option=True)

    if args.enable_spmt: 
        fatal("--enable-spmt is not supported by this entry point; "
              "use kmhv3.py or idealkmhv3.py instead.")
    
    # Keep kmhv2 runnable, but align with repo policy (BTB-only).
    args.bp_type = 'DecoupledBPUWithBTB'

    # l1cache prefetcher use stream, stride
    # l2cache prefetcher use pht, bop, cmc
    # disable l1prefetcher store pf train
    # disable l1 berti, l2 cdp
    args.l2_wrapper_hwp_type = "L2CompositeWithWorkerPrefetcher"
    args.kmh_align = True
    assert not args.external_memory_system
    if args.linux_checkpoint and (not args.raw_cpt or not args.dtb_filename or
                                  args.enable_difftest or args.ruby):
        fatal("Native Linux restore requires raw Classic FS and its DTB")
    if (args.linux_checkpoint and args.enable_revelator and
            not os.path.isfile(os.path.join(args.linux_checkpoint,
                                            "kmh-coupled-atomic-v1"))):
        fatal("Coupled native restore requires a pre-workload atomic checkpoint")
    if args.enable_revelator:
        if (args.ruby or args.xiangshan_ecore or args.functional_tlb or
                args.enable_difftest or getattr(args, "enable_trace_mode", False)):
            fatal("Revelator requires KMH V2 Classic timing MMU without difftest")
        if toMemorySize(args.mem_size) != 2 * 1024**3:
            fatal("Revelator ABI v1 requires 2 GiB RAM at 0x80000000")
        if args.cacheline_size != 64:
            fatal("Revelator ABI v1 requires 64-byte cache lines")
        if not (0 <= args.revelator_placement_threshold <= 100 and
                args.revelator_window_size > 0 and
                args.revelator_journal_size > 0):
            fatal("Invalid Revelator threshold, window, or journal size")

    test_mem_mode = 'timing'

    # override cpu class and clock
    if args.xiangshan_ecore:
        FutureClass = None
        args.cpu_clock = '2.4GHz'
    else:
        FutureClass = None

    test_sys = build_xiangshan_system(args)
    if args.linux_checkpoint:
        # Native checkpoints fill a preallocated backing store. The raw
        # payload path instead defers mapping to System::initState().
        test_sys.restore_from_gcpt = False
        test_sys.map_to_raw_cpt = False
        test_sys.gcpt_file = ""
    if ((args.enable_revelator or args.dtb_filename) and
            not test_sys.workload.dtb_filename):
        configure_xiangshan_linux_workload(test_sys, args)

    root = Root(full_system=True, system=test_sys)
    if maybe_handle_solver_runtime(root, args):
        sys.exit(0)

    Simulation.run_vanilla(args, root, test_sys, FutureClass)
