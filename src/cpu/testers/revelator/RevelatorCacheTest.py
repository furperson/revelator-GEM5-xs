# SPDX-License-Identifier: BSD-3-Clause
from m5.objects.ClockedObject import ClockedObject
from m5.params import *
from m5.proxy import Parent


class RevelatorCacheTest(ClockedObject):
    type = "RevelatorCacheTest"
    cxx_class = "gem5::RevelatorCacheTest"
    cxx_header = "cpu/testers/revelator/cache_test.hh"
    port0 = RequestPort("Coherent requests through private L2 zero")
    port1 = RequestPort("Coherent requests through private L2 one")
    system = Param.System(Parent.any, "Owning system")
    cache = Param.BaseCache("Private L2 under test")
    active_drain = Param.Bool(False, "Stop with a speculative read in flight")
