# -*- mode:python -*-

from m5.params import *
from m5.objects.ClockedObject import ClockedObject
from m5.SimObject import PyBindMethod

class RevelatorBandwidthMonitor(ClockedObject):
    type = 'RevelatorBandwidthMonitor'
    cxx_header = 'mem/revelator_bandwidth.hh'
    cxx_class = 'gem5::RevelatorBandwidthMonitor'

    mem_ctrls = VectorParam.MemCtrl(
        "Memory controllers at the common RAM boundary")
    period = Param.Cycles(256, "Sampling period in monitor clock cycles")
    capacity = Param.Unsigned(
        8, "Reference accepted bytes per monitor cycle, both directions")
    low_percent = Param.Percent(
        40, "Utilization at or below which the budget recovers")
    high_percent = Param.Percent(
        75, "Utilization at or above which the budget drops")
    max_degree = Param.Unsigned(3, "Maximum shared data-candidate budget")
    cxx_exports = [PyBindMethod("revelatorStateEmpty")]
