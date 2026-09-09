from ..target.arch import BnArchAdapter

class MIPSVArch(BnArchAdapter):
    ZERO_REG_NAMES = {"$0"}
    SYNTHETIC_REG_NAMES = {"$0", "$1", "$2", "$3", "$4", "$5", "$6", "$7", "$8", "$9", "$10", "$11", "$12",
                            "$13", "$14", "$15", "$16", "$17", "$18", "$19", "$20", "$21", "$22", "$23", "$24", 
                            "$25", "$26", "$27", "$28", "$29", "$30", "$31"}

    def __init__(self, view):
        super().__init__(view)

    def normalize_reg_write(self, reg_name, value, dest_size_bytes):
        if reg_name in MIPSVArch.ZERO_REG_NAMES:
            return None, value
        return reg_name, value

    def is_synthetic_reg(self, reg_name):
        return reg_name in MIPSVArch.SYNTHETIC_REG_NAMES

    def is_zero_reg(self, reg_name):
        return reg_name in MIPSVArch.ZERO_REG_NAMES