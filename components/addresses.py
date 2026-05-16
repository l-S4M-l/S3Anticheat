import struct
import json
import hashlib

class BaseAddressType:
    size: int | None = None

    def __init__(self, data: bytes | None = None):
        self.data = b""

        if data is not None:
            self.write(data)

    def write(self, data: bytes):
        if self.size is not None:
            self.data = data[:self.size]
        else:
            self.data = data

    def read(self):
        raise NotImplementedError

    def get_bytes(self) -> bytes:
        return self.data

class Function(BaseAddressType):
    def __init__(self, data = None, size=8):
        super().__init__(data)
        self.size = size

    def read(self) -> int:
        return self.data.hex(" ").upper()

class IntLittleEndian(BaseAddressType):
    size = 4

    def read(self) -> int:
        return int.from_bytes(self.data, "little")

class IntBigEndian(BaseAddressType):
    size = 4

    def read(self) -> int:
        return int.from_bytes(self.data, "big")

class FloatLittleEndian(BaseAddressType):
    size = 4

    def read(self) -> float:
        return struct.unpack("<f", self.data)[0]

class FloatBigEndian(BaseAddressType):
    size = 4

    def read(self) -> float:
        return struct.unpack(">f", self.data)[0]

class Bool(BaseAddressType):
    size = 1

    def read(self) -> bool:
        return self.data[0] != 0

class Bytes(BaseAddressType):
    size = None

    def read(self) -> bytes:
        return self.data



class AOB:
    def __init__(self,aob_bytes:str, expected_bytes:bytes, type:BaseAddressType):
        self.aob_bytes = aob_bytes
        self.aob_address = None
        self.aob_found = False
        self.offset = 0x0
        self.type:BaseAddressType = type
        self.expected_bytes = bytes.fromhex(expected_bytes)

class address:
    def __init__(self, default, address:int, type:BaseAddressType):
        self.address = address
        self.default = default
        self.type:BaseAddressType = type

class trick_addresses:
    @classmethod
    def list(cls):
        output = []

        for name, value in cls.__dict__.items():
            if isinstance(value, address):
                output.append(name)

        return output
    
    kickflip_dark_catch =                address(150, 0x340E7AC18, IntBigEndian())
    heelflip_dark_catch =                address(150, 0x340E7A058, IntBigEndian())
    _360_flip_dark_catch =               address(150, 0x340E7A8D8, IntBigEndian())
    _360_inward_heelflip_dark_catch =    address(150, 0x340E7A388, IntBigEndian())
    laser_flip_dark_catch =              address(150, 0x340E7A6B8, IntBigEndian())
    _360_hardflip_dark_catch =           address(150, 0x340E7A9E8, IntBigEndian())
    double_kickflip_dark_catch =         address(150, 0x340E7A278, IntBigEndian())
    triple_kickflip_dark_catch =         address(150, 0x340E79C18, IntBigEndian())
    quad_kickflip_dark_catch =           address(150, 0x340E7AE38, IntBigEndian())
    double_heelflip_dark_catch =         address(150, 0x340E7BB08, IntBigEndian())
    triple_heelflip_dark_catch =         address(150, 0x340E7C8D8, IntBigEndian())
    quad_heelflip_dark_catch =           address(150, 0x340E7C9E8, IntBigEndian())
    nollie_heelflip_dark_catch =         address(150, 0x340E7B5A8, IntBigEndian())
    nollie_kickflip_dark_catch =         address(150, 0x340E7D378, IntBigEndian())
    nollie_360_flip_dark_catch =         address(150, 0x340E7C5A8, IntBigEndian())
    nollie_360_inward_heel_dark_catch =  address(150, 0x340E7C498, IntBigEndian())
    nollie_laser_flip_dark_catch =       address(150, 0x340E7C7C8, IntBigEndian())
    nollie_360_hardflip_dark_catch =     address(150, 0x340E7CD18, IntBigEndian())
    nollie_double_heelflip_dark_catch =  address(150, 0x340E7BE38, IntBigEndian())
    nollie_triple_heelflip_dark_catch =  address(150, 0x340E7C388, IntBigEndian())
    nollie_quad_heelflip_dark_catch =    address(150, 0x340E7BC18, IntBigEndian())
    nollie_double_kickflip_dark_catch =  address(150, 0x340E7B9F8, IntBigEndian())
    nollie_triple_kickflip_dark_catch =  address(150, 0x340E7D048, IntBigEndian())
    nollie_quad_kickflip_dark_catch =    address(150, 0x340E7D158, IntBigEndian())
    ollie =                              address( 10, 0x340E6DE58, IntBigEndian())
    kickflip =                           address(100, 0x340E6ADC0, IntBigEndian())
    heelflip =                           address(100, 0x340E6AB90, IntBigEndian())
    pop_shuvit =                         address(100, 0x340E6DD48, IntBigEndian())
    fs_pop_shuvit =                      address(100, 0x340E76690, IntBigEndian())
    _360_pop_shuvit =                    address(150, 0x340E749F8, IntBigEndian())
    fs_360_pop_shuvit =                  address(150, 0x340E773A8, IntBigEndian())
    varial_kickflip =                    address(200, 0x340E6EA18, IntBigEndian())
    inward_heelflip =                    address(225, 0x340E6AED0, IntBigEndian())
    varial_heelflip =                    address(200, 0x340E6E908, IntBigEndian())
    hardflip =                           address(225, 0x340E69FF0, IntBigEndian())
    _360_flip =                          address(250, 0x340E74B08, IntBigEndian())
    _360_inward_heelflip =               address(300, 0x340E748E8, IntBigEndian())
    laser_flip =                         address(250, 0x340E6A100, IntBigEndian())
    _360_hardflip =                      address(300, 0x340E74C28, IntBigEndian())
    double_kickflip =                    address(150, 0x340E6A840, IntBigEndian())
    triple_kickflip =                    address(200, 0x340E6A330, IntBigEndian())
    quad_kickflip =                      address(250, 0x340E6A210, IntBigEndian())
    double_heelflip =                    address(150, 0x340E6AA80, IntBigEndian())
    triple_heelflip =                    address(200, 0x340E6A960, IntBigEndian())
    quad_heelflip =                      address(250, 0x340E6ACA0, IntBigEndian())
    nollie =                             address( 10, 0x340E705E8, IntBigEndian())
    nollie_heelflip =                    address(100, 0x340E71738, IntBigEndian())
    nollie_kickflip =                    address(100, 0x340E70B48, IntBigEndian())
    nollie_pop_shuvit =                  address(100, 0x340E70C58, IntBigEndian())
    nollie_fs_pop_shuvit =               address(100, 0x340E710B8, IntBigEndian())
    nollie_360_pop_shuvit =              address(150, 0x340E712D8, IntBigEndian())
    nollie_fs_360_pop_shuvit =           address(150, 0x340E713E8, IntBigEndian())
    nollie_varial_kickflip =             address(200, 0x340E6F5D8, IntBigEndian())
    nollie_inward_heelflip =             address(250, 0x340E70A38, IntBigEndian())
    nollie_hardflip =                    address(250, 0x340E711C8, IntBigEndian())
    nollie_varial_heelflip =             address(200, 0x340E70D68, IntBigEndian())
    nollie_360_flip =                    address(275, 0x340E6FE68, IntBigEndian())
    nollie_360_inward_heel =             address(300, 0x340E6FC38, IntBigEndian())
    nollie_laser_flip =                  address(275, 0x340E70FA8, IntBigEndian())
    nollie_360_hardflip =                address(300, 0x340E6FB28, IntBigEndian())
    nollie_double_heelflip =             address(150, 0x340E71848, IntBigEndian())
    nollie_triple_heelflip =             address(200, 0x340E714F8, IntBigEndian())
    nollie_quad_heelflip =               address(250, 0x340E71618, IntBigEndian())
    nollie_double_kickflip =             address(150, 0x340E70808, IntBigEndian())
    nollie_triple_kickflip =             address(200, 0x340E70918, IntBigEndian())
    nollie_quad_kickflip =               address(250, 0x340E70E88, IntBigEndian())
    late_kickflip =                      address(150, 0x340E7AF48, IntBigEndian())
    late_heelflip =                      address(150, 0x340E7B278, IntBigEndian())
    late_backfoot_heelflip =             address(150, 0x340E7A498, IntBigEndian())
    late_backfoot_kickflip =             address(150, 0x340E7A5A8, IntBigEndian())
    late_shuvit =                        address(150, 0x340E7AAF8, IntBigEndian())
    late_fs_shuvit =                     address(150, 0x340E7B168, IntBigEndian())
    late_flip_dark_catch =               address(150, 0x340E7B058, IntBigEndian())
    nollie_kickflip_underflip =          address(150, 0x340E7D268, IntBigEndian())
    heelflip_underflip =                 address(150, 0x340E79F48, IntBigEndian())
    nollie_pop_shuvit_underflip =        address(150, 0x340E7C168, IntBigEndian())
    nollie_heelflip_underflip =          address(150, 0x340E7B498, IntBigEndian())
    pop_shuvit_underflip =               address(150, 0x340E79B08, IntBigEndian())
    kickflip_underflip =                 address(150, 0x340E7A7C8, IntBigEndian())
    bs_grab =                            address( 20, 0x340E75178, IntBigEndian())
    fs_grab =                            address( 20, 0x340E77078, IntBigEndian())
    double_grab =                        address( 20, 0x340E77298, IntBigEndian())
    nosebone =                           address( 60, 0x340E76580, IntBigEndian())
    tailbone =                           address( 60, 0x340E774B8, IntBigEndian())
    stiffy =                             address( 60, 0x340E769D0, IntBigEndian())
    tuck_knee =                          address( 60, 0x340E767A0, IntBigEndian())
    no_foot_air =                        address(100, 0x340E70088, IntBigEndian())
    bs_tweak =                           address( 60, 0x340E74318, IntBigEndian())
    melon =                              address( 60, 0x340E747C8, IntBigEndian())
    cross_bone =                         address( 60, 0x340E74428, IntBigEndian())
    method =                             address( 60, 0x340E746B8, IntBigEndian())
    nose_grab =                          address( 80, 0x340E706F8, IntBigEndian())
    tail_grab =                          address( 80, 0x340E6F198, IntBigEndian())
    christ_air =                         address(100, 0x340E731E8, IntBigEndian())
    bs_shifty_nose_grab =                address(100, 0x340E6F908, IntBigEndian())
    fs_shifty_nose_grab =                address(100, 0x340E6F7F8, IntBigEndian())
    fs_shifty_tail_grab =                address(100, 0x340E6E7F8, IntBigEndian())
    bs_shifty_tail_grab =                address(100, 0x340E6EB28, IntBigEndian())
    stale =                              address(120, 0x340E6D998, IntBigEndian())
    mute =                               address(120, 0x340E6A730, IntBigEndian())
    stale_tailbone =                     address(140, 0x340E6F088, IntBigEndian())
    stale_nosebone =                     address(140, 0x340E6F3B8, IntBigEndian())
    stale_tuck_knee =                    address(140, 0x340E6EE68, IntBigEndian())
    mute_nosebone =                      address(140, 0x340E702A8, IntBigEndian())
    mute_tailbone =                      address(140, 0x340E6A510, IntBigEndian())
    mute_tuck_knee =                     address(140, 0x340E70198, IntBigEndian())
    superdude =                          address( 50, 0x340E6F4C8, IntBigEndian())
    crail =                              address( 80, 0x340E79388, IntBigEndian())
    seatbelt =                           address( 80, 0x340E6E3B8, IntBigEndian())
    fs_shifty_crail =                    address(100, 0x340E79278, IntBigEndian())
    fs_shifty_seatbelt =                 address(100, 0x340E6E198, IntBigEndian())
    bs_shifty_seatbelt =                 address(100, 0x340E6E088, IntBigEndian())
    rocket_air =                         address(300, 0x340E6E2A8, IntBigEndian())
    front_foot =                         address( 30, 0x340E6DC28, IntBigEndian())
    back_foot =                          address( 30, 0x340E6DF68, IntBigEndian())
    frigid_air =                         address(100, 0x340E6CDE0, IntBigEndian())
    bs_shifty_crail =                    address(100, 0x340E79498, IntBigEndian())
    fs_one_foot =                        address(100, 0x340E784A8, IntBigEndian())
    judo =                               address(100, 0x340E73A78, IntBigEndian())
    one_foot =                           address(100, 0x340E73748, IntBigEndian())
    dog_piss =                           address(140, 0x340E6F6E8, IntBigEndian())
    judo_nose_grab =                     address(140, 0x340E6FA18, IntBigEndian())
    airwalk =                            address(140, 0x340E6F2A8, IntBigEndian())
    one_foot_tail_grab =                 address(140, 0x340E6E4C8, IntBigEndian())
    benihanna =                          address(140, 0x340E6E5D8, IntBigEndian())
    tailwalk =                           address(140, 0x340E6F2A8, IntBigEndian())
    bs_fingerflip =                      address(150, 0x340E73FD8, IntBigEndian())
    fs_fingerflip =                      address(150, 0x340E775C8, IntBigEndian())
    fs_varial =                          address(150, 0x340E778F8, IntBigEndian())
    bs_varial =                          address(150, 0x340E74F58, IntBigEndian())
    bs_to_mute =                         address(150, 0x340E74E48, IntBigEndian())
    fs_to_stale =                        address(150, 0x340E777E8, IntBigEndian())
    nose_fingerflip =                    address(150, 0x340E704C8, IntBigEndian())
    tail_flip =                          address( 80, 0x340E6F198, IntBigEndian())
    stale_flip =                         address(120, 0x340E6D998, IntBigEndian())
    stale_to_fs =                        address(150, 0x340E6EF78, IntBigEndian())
    mute_flip =                          address(150, 0x340E6D440, IntBigEndian())
    mute_to_bs =                         address(150, 0x340E6A620, IntBigEndian())
    crail_to_tail =                      address(150, 0x340E78F48, IntBigEndian())
    seatbelt_to_nose =                   address(150, 0x340E6D6D0, IntBigEndian())
    judo_footplant =                     address(100, 0x340E74208, IntBigEndian())
    fastplant =                          address(100, 0x340E776D8, IntBigEndian())
    bs_footplant =                       address(100, 0x340E740E8, IntBigEndian())
    fs_footplant =                       address(100, 0x340E768B0, IntBigEndian())
    bean_plant =                         address(100, 0x340E74D38, IntBigEndian())
    bs_fastplant =                       address(100, 0x340E75068, IntBigEndian())
    fs_boneless =                        address(100, 0x340E797C8, IntBigEndian())
    fs_fastplant =                       address(100, 0x340E76F58, IntBigEndian())
    fs_50_50 =                           address( 20, 0x340E76D00, IntBigEndian())
    fs_5_0 =                             address( 40, 0x340E787D8, IntBigEndian())
    fs_crooked =                         address( 60, 0x340E77D38, IntBigEndian())
    fs_overcrooks =                      address( 60, 0x340E6CEF0, IntBigEndian())
    fs_smith =                           address(150, 0x340E6C538, IntBigEndian())
    fs_willy =                           address( 20, 0x340E6C428, IntBigEndian())
    fs_feeble =                          address(150, 0x340E72638, IntBigEndian())
    fs_over_will =                       address( 80, 0x340E6D220, IntBigEndian())
    fs_salad =                           address( 60, 0x340E6D330, IntBigEndian())
    fs_nosegrind =                       address( 40, 0x340E6B318, IntBigEndian())
    fs_board =                           address( 50, 0x340E78E38, IntBigEndian())
    fs_lip =                             address( 50, 0x340E6C208, IntBigEndian())
    fs_nose =                            address( 80, 0x340E6B648, IntBigEndian())
    fs_tail =                            address( 80, 0x340E6C658, IntBigEndian())
    fs_noseblunt =                       address(150, 0x340E6B538, IntBigEndian())
    fs_blunt =                           address(150, 0x340E785B8, IntBigEndian())
    bs_grab_fs_50_50 =                   address( 40, 0x340E76AE0, IntBigEndian())
    fs_grab_fs_50_50 =                   address( 40, 0x340E76BF0, IntBigEndian())
    fs_grab_fs_5_0 =                     address( 40, 0x340E788E8, IntBigEndian())
    nose_grab_fs_5_0 =                   address( 60, 0x340E786C8, IntBigEndian())
    fs_grab_fs_salad =                   address( 40, 0x340E6D000, IntBigEndian())
    nose_grab_fs_salad =                 address( 60, 0x340E6D110, IntBigEndian())
    bs_grab_fs_nose_grind =              address( 40, 0x340E6B868, IntBigEndian())
    tail_grab_fs_nose_grind =            address( 60, 0x340E6B978, IntBigEndian())
    bs_grab_fs_crooks =                  address( 40, 0x340E77E48, IntBigEndian())
    tail_grab_fs_crooks =                address( 60, 0x340E77C28, IntBigEndian())
    tail_grab_fs_overcrooks =            address( 60, 0x340E6CCD0, IntBigEndian())
    bs_grab_fs_overcrooks =              address( 40, 0x340E6CBC0, IntBigEndian())
    tail_grab_fs_nose_slide =            address( 80, 0x340E6B758, IntBigEndian())
    tail_grab_fs_noseblunt =             address(150, 0x340E6B1F8, IntBigEndian())
    nose_grab_fs_tail_slide =            address( 80, 0x340E6C318, IntBigEndian())
    nose_grab_fs_blunt =                 address(150, 0x340E78D28, IntBigEndian())
    fs_dark_slide =                      address( 50, 0x340E77A08, IntBigEndian())
    fs_dark_slide_tail_grab =            address( 50, 0x340E78398, IntBigEndian())
    fs_dark_slide_nose_grab =            address( 50, 0x340E78288, IntBigEndian())
    fs_dark_slide_double_grab =          address( 50, 0x340E77B18, IntBigEndian())
    bs_50_50 =                           address( 20, 0x340E75E48, IntBigEndian())
    bs_5_0 =                             address( 40, 0x340E75D38, IntBigEndian())
    bs_nosegrind =                       address( 40, 0x340E71EA8, IntBigEndian())
    bs_crooked =                         address( 60, 0x340E753A8, IntBigEndian())
    bs_overcrooks =                      address( 60, 0x340E73DB8, IntBigEndian())
    bs_salad =                           address( 60, 0x340E72EB8, IntBigEndian())
    bs_smith =                           address(150, 0x340E72DA8, IntBigEndian())
    bs_willy =                           address( 20, 0x340E73528, IntBigEndian())
    bs_over_willy =                      address( 80, 0x340E73CA8, IntBigEndian())
    bs_feeble =                          address(150, 0x340E72638, IntBigEndian())
    bs_board =                           address( 50, 0x340E76250, IntBigEndian())
    bs_lip =                             address( 50, 0x340E71C88, IntBigEndian())
    bs_nose =                            address( 80, 0x340E73968, IntBigEndian())
    bs_tail =                            address( 80, 0x340E730D8, IntBigEndian())
    bs_noseblunt =                       address(150, 0x340E720C8, IntBigEndian())
    bs_blunt =                           address(150, 0x340E76470, IntBigEndian())
    fs_grab_bs_50_50 =                   address( 40, 0x340E75C28, IntBigEndian())
    bs_grab_bs_50_50 =                   address( 40, 0x340E75F20, IntBigEndian())
    fs_grab_bs_5_0 =                     address( 40, 0x340E76030, IntBigEndian())
    nose_grab_bs_5_0 =                   address( 60, 0x340E76360, IntBigEndian())
    fs_grab_bs_salad =                   address( 40, 0x340E72FC8, IntBigEndian())
    nose_grab_bs_salad =                 address( 60, 0x340E72C98, IntBigEndian())
    bs_grab_bs_nose_grind =              address( 40, 0x340E71FB8, IntBigEndian())
    tail_grab_bs_nose_grind =            address( 60, 0x340E73858, IntBigEndian())
    bs_grab_bs_crooks =                  address( 40, 0x340E756D8, IntBigEndian())
    tail_grab_bs_crooks =                address( 60, 0x340E75A08, IntBigEndian())
    tail_grab_bs_overcrooks =            address( 60, 0x340E73B98, IntBigEndian())
    bs_grab_bs_overcrooks =              address( 40, 0x340E73EC8, IntBigEndian())
    tail_grab_bs_nose_slide =            address( 80, 0x340E73638, IntBigEndian())
    tail_grab_bs_noseblunt =             address(150, 0x340E721E8, IntBigEndian())
    nose_grab_bs_blunt =                 address(150, 0x340E76140, IntBigEndian())
    nose_grab_bs_tail_slide =            address( 80, 0x340E73418, IntBigEndian())
    bs_dark_slide_nose_grab =            address( 50, 0x340E758F8, IntBigEndian())
    bs_dark_slide_tail_grab =            address( 50, 0x340E72528, IntBigEndian())
    bs_dark_slide =                      address( 50, 0x340E75B18, IntBigEndian())
    bs_dark_slide_double_grab =          address( 50, 0x340E757E8, IntBigEndian())
    fs_handplant =                       address(100, 0x340E77F58, IntBigEndian())
    fs_tailbone_plant =                  address(150, 0x340E78068, IntBigEndian())
    fs_tuck_knee_plant =                 address(150, 0x340E77188, IntBigEndian())
    fs_boned_plant =                     address(150, 0x340E6C0F8, IntBigEndian())
    stiffy_handplant =                   address(150, 0x340E6BB98, IntBigEndian())
    one_foot_plant =                     address(150, 0x340E72B88, IntBigEndian())
    judo_handplant =                     address(150, 0x340E72858, IntBigEndian())
    frigid_plant =                       address(150, 0x340E6BDB8, IntBigEndian())
    fs_gymnast_plant =                   address(150, 0x340E6BCA8, IntBigEndian())
    gymnast_plant =                      address(150, 0x340E72A78, IntBigEndian())
    bs_handplant =                       address(100, 0x340E722F8, IntBigEndian())
    crossbone_handplant =                address(150, 0x340E72748, IntBigEndian())
    method_handplant =                   address(150, 0x340E72968, IntBigEndian())
    tweak_plant =                        address(150, 0x340E71B78, IntBigEndian())
    bs_tuck_knee_plant =                 address(150, 0x340E72408, IntBigEndian())
    fs_one_foot_plant =                  address(150, 0x340E6BA88, IntBigEndian())
    manual =                             address( 40, 0x340E6EC38, IntBigEndian())
    nose_manual =                        address( 40, 0x340E6FD48, IntBigEndian())
    no_comply =                          address(200, 0x340E6FF78, IntBigEndian())
    hippy_jump =                         address( 60, 0x340E6AFE0, IntBigEndian())
    coffin =                             address( 20, 0x340E732F8, IntBigEndian())
    powerslide =                         address( 40, 0x340E76DD8, IntBigEndian())
    bs_revert =                          address( 10, 0x340E745F8, IntBigEndian())
    fs_revert =                          address( 10, 0x340E76E98, IntBigEndian())
    dark_late_kickflip =                 address( 50, 0x340E7BF48, IntBigEndian())
    dark_late_heelflip =                 address( 50, 0x340E7CAF8, IntBigEndian())
    dark_late_fs_shuvit =                address( 50, 0x340E7C058, IntBigEndian())
    dark_late_shuvit =                   address( 50, 0x340E7B7C8, IntBigEndian())
    unkown =                             address(150, 0x340E78178, IntBigEndian())
    unkown_2 =                           address( 40, 0x340E74538, IntBigEndian())
    unkown_3 =                           address( 50, 0x340E78B08, IntBigEndian())
    unkown_4 =                           address( 50, 0x340E71D98, IntBigEndian())
    unkown_5 =                           address( 50, 0x340E75298, IntBigEndian())
    unkown_6 =                           address( 50, 0x340E6B428, IntBigEndian())

class function_AOBS:
    @classmethod
    def list(cls):
        output = []

        for name, value in cls.__dict__.items():
            if isinstance(value, address):
                output.append(name)

        return output
    @classmethod
    def items(cls):
        output = []

        for name, value in cls.__dict__.items():
            if isinstance(value, AOB):
                output.append((name, value))

        return output

    nofall1 = AOB(
        aob_bytes="0F 38 F0 84 18 C0 00 00 00 C5 F9 6E C0 C5 FA 5A C0 C5 FB 11 85 80 01 00 00 8B",
        type=Function(size=9),
        expected_bytes = "0F 38 F0 84 18 C0 00 00 00"
        )
    
    nofall2 = AOB(
        aob_bytes="0F 38 F0 84 18 C0 00 00 00 C5 F9 6E C0 C5 FA 5A C0 C5 FB 11 85 80 01 00 00 0F",
        type=Function(size=9),
        expected_bytes = "0F 38 F0 84 18 C0 00 00 00"
        )
    
    nofall3 = AOB(
        aob_bytes="88 84 19 93 0D 00 00",
        type=Function(size=7),
        expected_bytes = "88 84 19 93 0D 00 00"
        )
    
    nofall4 = AOB(
        aob_bytes="C6 44 18 45 01 48 8B 85 98",
        type=Function(size=5),
        expected_bytes = "C6 44 18 45 01"
        )

    airtimer = AOB(
        aob_bytes="0F 38 F1 44 19 2C 75",
        type=Function(size=6),
        expected_bytes="0F 38 F1 44 19 2C"
        )

    speed_cap = AOB(
        aob_bytes="C6 44 18 45 01 48 8B 85 98 00 00 00 C6 84 18 6A 40 00 00 00",
        type=Function(size=5),
        expected_bytes = "C6 44 18 45 01"
        )
    
class other_AOBS:
    @classmethod
    def list(cls):
        output = []

        for name, value in cls.__dict__.items():
            if isinstance(value, address):
                output.append(name)

        return output
    @classmethod
    def items(cls):
        output = []

        for name, value in cls.__dict__.items():
            if isinstance(value, AOB):
                output.append((name, value))

        return output

    varial_kickflip        = AOB(aob_bytes="3D 60 A9 17 36 C1 55 E7 4E 5C FE 19 00 00 00 00 00 00 00 00 00 00 00 00"*4 , type=Bytes(), expected_bytes="3D 60 A9 17 36 C1 55 E7 4E 5C FE 19 00 00 00 00 00 00 00 00 00 00 00 00"*4)
    varial_heelflip        = AOB(aob_bytes="3D 60 A9 17 36 BE BC 9C 4E 5C FE 19 00 00 00 00 00 00 00 00 00 00 00 00"*4 , type=Bytes(), expected_bytes="3D 60 A9 17 36 BE BC 9C 4E 5C FE 19 00 00 00 00 00 00 00 00 00 00 00 00"*4)
    nollie_varial_heelflip = AOB(aob_bytes="3D 5A 89 8F 86 A3 23 4B 49 A1 59 84 B0 1C 31 90 00 00 00 00 00 00 00 00"*4 , type=Bytes(), expected_bytes="3D 5A 89 8F 86 A3 23 4B 49 A1 59 84 B0 1C 31 90 00 00 00 00 00 00 00 00"*4)
    nollie_varial_kickflip = AOB(aob_bytes="3D 5A 89 8F 86 A3 23 C1 40 0F 77 B4 B0 1C 31 90 00 00 00 00 00 00 00 00"*4 , type=Bytes(), expected_bytes="3D 5A 89 8F 86 A3 23 C1 40 0F 77 B4 B0 1C 31 90 00 00 00 00 00 00 00 00"*4)

class other_values:
    @classmethod
    def list(cls):
        output = []

        for name, value in cls.__dict__.items():
            if isinstance(value, address):
                output.append(name)

        return output

    kinda_awful = address(0.6, 0x340E5F358, FloatBigEndian())
    ollie_height = address(-2, 0x301857F1C, FloatBigEndian())
    plant_height = address(2, 0x340E5DEB0, FloatBigEndian())

    multiplier1 = address(1,    0x340E68240, FloatBigEndian())
    multiplier2 = address(0.5,  0x340E68244, FloatBigEndian())
    multiplier3 = address(0.25, 0x340E68248, FloatBigEndian())

HASH_VALUES = {
    "private_key": None,
    "seed": None,

    "trick_addresses": {
        "kickflip_dark_catch": None,
        "heelflip_dark_catch": None,
        "_360_flip_dark_catch": None,
        "_360_inward_heelflip_dark_catch": None,
        "laser_flip_dark_catch": None,
        "_360_hardflip_dark_catch": None,
        "double_kickflip_dark_catch": None,
        "triple_kickflip_dark_catch": None,
        "quad_kickflip_dark_catch": None,
        "double_heelflip_dark_catch": None,
        "triple_heelflip_dark_catch": None,
        "quad_heelflip_dark_catch": None,
        "nollie_heelflip_dark_catch": None,
        "nollie_kickflip_dark_catch": None,
        "nollie_360_flip_dark_catch": None,
        "nollie_360_inward_heel_dark_catch": None,
        "nollie_laser_flip_dark_catch": None,
        "nollie_360_hardflip_dark_catch": None,
        "nollie_double_heelflip_dark_catch": None,
        "nollie_triple_heelflip_dark_catch": None,
        "nollie_quad_heelflip_dark_catch": None,
        "nollie_double_kickflip_dark_catch": None,
        "nollie_triple_kickflip_dark_catch": None,
        "nollie_quad_kickflip_dark_catch": None,

        "ollie": None,
        "kickflip": None,
        "heelflip": None,
        "pop_shuvit": None,
        "fs_pop_shuvit": None,
        "_360_pop_shuvit": None,
        "fs_360_pop_shuvit": None,
        "varial_kickflip": None,
        "inward_heelflip": None,
        "varial_heelflip": None,
        "hardflip": None,
        "_360_flip": None,
        "_360_inward_heelflip": None,
        "laser_flip": None,
        "_360_hardflip": None,
        "double_kickflip": None,
        "triple_kickflip": None,
        "quad_kickflip": None,
        "double_heelflip": None,
        "triple_heelflip": None,
        "quad_heelflip": None,

        "nollie": None,
        "nollie_heelflip": None,
        "nollie_kickflip": None,
        "nollie_pop_shuvit": None,
        "nollie_fs_pop_shuvit": None,
        "nollie_360_pop_shuvit": None,
        "nollie_fs_360_pop_shuvit": None,
        "nollie_varial_kickflip": None,
        "nollie_inward_heelflip": None,
        "nollie_hardflip": None,
        "nollie_varial_heelflip": None,
        "nollie_360_flip": None,
        "nollie_360_inward_heel": None,
        "nollie_laser_flip": None,
        "nollie_360_hardflip": None,
        "nollie_double_heelflip": None,
        "nollie_triple_heelflip": None,
        "nollie_quad_heelflip": None,
        "nollie_double_kickflip": None,
        "nollie_triple_kickflip": None,
        "nollie_quad_kickflip": None,

        "late_kickflip": None,
        "late_heelflip": None,
        "late_backfoot_heelflip": None,
        "late_backfoot_kickflip": None,
        "late_shuvit": None,
        "late_fs_shuvit": None,
        "late_flip_dark_catch": None,
        "nollie_kickflip_underflip": None,
        "heelflip_underflip": None,
        "nollie_pop_shuvit_underflip": None,
        "nollie_heelflip_underflip": None,
        "pop_shuvit_underflip": None,
        "kickflip_underflip": None,

        "bs_grab": None,
        "fs_grab": None,
        "double_grab": None,
        "nosebone": None,
        "tailbone": None,
        "stiffy": None,
        "tuck_knee": None,
        "no_foot_air": None,
        "bs_tweak": None,
        "melon": None,
        "cross_bone": None,
        "method": None,
        "nose_grab": None,
        "tail_grab": None,
        "christ_air": None,
        "bs_shifty_nose_grab": None,
        "fs_shifty_nose_grab": None,
        "fs_shifty_tail_grab": None,
        "bs_shifty_tail_grab": None,
        "stale": None,
        "mute": None,
        "stale_tailbone": None,
        "stale_nosebone": None,
        "stale_tuck_knee": None,
        "mute_nosebone": None,
        "mute_tailbone": None,
        "mute_tuck_knee": None,
        "superdude": None,
        "crail": None,
        "seatbelt": None,
        "fs_shifty_crail": None,
        "fs_shifty_seatbelt": None,
        "bs_shifty_seatbelt": None,
        "rocket_air": None,
        "front_foot": None,
        "back_foot": None,
        "frigid_air": None,
        "bs_shifty_crail": None,
        "fs_one_foot": None,
        "judo": None,
        "one_foot": None,
        "dog_piss": None,
        "judo_nose_grab": None,
        "airwalk": None,
        "one_foot_tail_grab": None,
        "benihanna": None,
        "tailwalk": None,

        "bs_fingerflip": None,
        "fs_fingerflip": None,
        "fs_varial": None,
        "bs_varial": None,
        "bs_to_mute": None,
        "fs_to_stale": None,
        "nose_fingerflip": None,
        "tail_flip": None,
        "stale_flip": None,
        "stale_to_fs": None,
        "mute_flip": None,
        "mute_to_bs": None,
        "crail_to_tail": None,
        "seatbelt_to_nose": None,

        "judo_footplant": None,
        "fastplant": None,
        "bs_footplant": None,
        "fs_footplant": None,
        "bean_plant": None,
        "bs_fastplant": None,
        "fs_boneless": None,
        "fs_fastplant": None,

        "fs_50_50": None,
        "fs_5_0": None,
        "fs_crooked": None,
        "fs_overcrooks": None,
        "fs_smith": None,
        "fs_willy": None,
        "fs_feeble": None,
        "fs_over_will": None,
        "fs_salad": None,
        "fs_nosegrind": None,
        "fs_board": None,
        "fs_lip": None,
        "fs_nose": None,
        "fs_tail": None,
        "fs_noseblunt": None,
        "fs_blunt": None,

        "bs_50_50": None,
        "bs_5_0": None,
        "bs_nosegrind": None,
        "bs_crooked": None,
        "bs_overcrooks": None,
        "bs_salad": None,
        "bs_smith": None,
        "bs_willy": None,
        "bs_over_willy": None,
        "bs_feeble": None,
        "bs_board": None,
        "bs_lip": None,
        "bs_nose": None,
        "bs_tail": None,
        "bs_noseblunt": None,
        "bs_blunt": None,

        "fs_handplant": None,
        "fs_tailbone_plant": None,
        "fs_tuck_knee_plant": None,
        "fs_boned_plant": None,
        "stiffy_handplant": None,
        "one_foot_plant": None,
        "judo_handplant": None,
        "frigid_plant": None,
        "fs_gymnast_plant": None,
        "gymnast_plant": None,
        "bs_handplant": None,
        "crossbone_handplant": None,
        "method_handplant": None,
        "tweak_plant": None,
        "bs_tuck_knee_plant": None,
        "fs_one_foot_plant": None,

        "manual": None,
        "nose_manual": None,
        "no_comply": None,
        "hippy_jump": None,
        "coffin": None,
        "powerslide": None,
        "bs_revert": None,
        "fs_revert": None,

        "dark_late_kickflip": None,
        "dark_late_heelflip": None,
        "dark_late_fs_shuvit": None,
        "dark_late_shuvit": None,

        "unkown": None,
        "unkown_2": None,
        "unkown_3": None,
        "unkown_4": None,
        "unkown_5": None,
        "unkown_6": None,
    },

    "function_aobs": {
        "nofall1": None,
        "nofall2": None,
        "nofall3": None,
        "nofall4": None,
        "airtimer": None,
        "speed_cap": None,
    },
    "other_aobs":{
        "varial_kickflip": None,
        "varial_heelflip": None,
        "nollie_varial_heelflip": None,
        "nollie_varial_kickflip": None,
    },

    "other_values": {
        "kinda_awful": None,
    },
}

def hash_vals( hashable_json:dict):

    final_data = json.dumps(hashable_json)
    final_hash = hashlib.blake2s(final_data.encode(),digest_size=10).hexdigest()

    return final_hash
