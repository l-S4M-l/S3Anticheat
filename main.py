from QTS3native import qtElements
from QTS3native.qtElements import bind_vals, input_types
from QTS3native.keylistener import Keys as key_vals
from QTS3native.rpcs3Hooks import Controller, ControllerThread 
from QTS3native.log_gui import log_window
from PyQt5.QtWidgets import QApplication
from components.PRIVATEKEY import *
from components.addresses import *
from PyQt5 import QtGui, QtCore
import clipboard
import hashlib
import struct
import json
import time
import sys
import re
VERSION = 0.1



class base_menu(qtElements.sub_menu):
    def __init__(self, parent=None):
        super().__init__(parent)

        self.set_title("Skate 3 Anticheat")

        self.only_element = qtElements.menu_item()
        self.only_element.set_text("Dont cheat!")

        self.add_item(self.only_element)

    def b_button_pressed(self):
        super().b_button_pressed()

        if self.menu_controller:
            self.menu_controller.close_menu()



class logger_menu_controller(qtElements.menu_controller):
    def __init__(self, parent=None, input_type = input_types.controller):
        super().__init__(parent, input_type)
        self.logger = log_window(width=1000)
        self.logger.setupUi()
        self.logger.show()

        self.function_aobs = function_AOBS()
        

        self.hashable_data = HASH_VALUES

        self.logger.x_offset = 10
        self.logger.y_offset = 20

        self.logger.label.setStyleSheet("background-color: rgba(255, 170, 255,0);")
        font = QtGui.QFont("Bahnschrift SemiBold", 20)
        self.logger.label.setFont(font)

        self.logger._set_text("ATTEMPTING TO GET ALL AOBS")
        self.aob_check_timer = QtCore.QTimer()
        self.aob_check_timer.timeout.connect(self.aob_check_event)
        self.aob_check_timer.start(10000)
        self.aob_check_event()

    def aob_check_event(self):
        aobs_list: list[(str, AOB)] = self.function_aobs.items() 
        all_found = True


        for _, the_aob in aobs_list:
            the_aob:AOB = the_aob

            if the_aob.aob_found == False:
                all_found = False

        if all_found == False:
            self.aob_scan_mods()

        if all_found == True:
            self.logger._set_text("Found all AOBS")
            self.aob_check_timer.stop()
            self.anticheat_check_timer = QtCore.QTimer()
            self.anticheat_check_timer.timeout.connect(self.anticheat_event_loop)
            self.anticheat_check_timer.start(1000)
            self.anticheat_event_loop()

    def hash_vals(self):
        current_time = int(time.time())
        secret_key = PRIVATEKEY

        self.hashable_data["private_key"] = secret_key
        self.hashable_data["seed"] = current_time

        final_hash = hash_vals(self.hashable_data)

        final_string = f"hash: {final_hash}\nseed: {current_time}\nversion: {VERSION}"
        self.logger._set_text(final_string)



    def anticheat_event_loop(self):
        rpcs3_process = self.internal_menu_controller.rpcs3_process

        trick_list:list[str] = trick_addresses.list()
        for trick in trick_list:
            trick_var:address = getattr(trick_addresses, trick)

            bytes = rpcs3_process.read_bytes(trick_var.address, trick_var.type.size)

            trick_var.type.write(bytes)

            self.hashable_data["trick_addresses"][trick] = trick_var.type.read()

        aob_list: list[(str, AOB)] = self.function_aobs.items()
        for name, the_aob in aob_list:
            the_aob:AOB = the_aob
            aob_address = the_aob.aob_address
            aob_bytes = rpcs3_process.read_bytes(aob_address, the_aob.type.size)
            the_aob.type.write(aob_bytes)
            self.hashable_data["function_aobs"][name] = the_aob.type.read()


        self.hash_vals()
    
    def find_function_area(self):
        rpcs3_process = self.internal_menu_controller.rpcs3_process

        pointer_bytes = bytearray(rpcs3_process.read_bytes(0x500FC5648, 8))

        if pointer_bytes[6] == 0x08:
            pointer_bytes[6] = 0x00

        pointer_address = int.from_bytes(pointer_bytes, byteorder="little", signed=True)

        return pointer_address

    def on_aob_found(self, name, aob:AOB):
        pass

    def aob_scan_mods(self):
        rpcs3_process = self.internal_menu_controller.rpcs3_process

        aob_items = list(self.function_aobs.items())

        # prep AoBs
        for name, aob in aob_items:
            aob.aob_address = None
            aob.aob_found = False
            aob._bytes = bytes.fromhex(aob.aob_bytes)
            aob._length = len(aob._bytes)

        longest_aob = max(aob._length for name, aob in aob_items)
        overlap = longest_aob - 1

        base_area = self.find_function_area() - 0x9000000

        REGION_SIZE = 0x10000000       # 256 MB
        CHUNK_SIZE = 32 * 1024 * 1024  # 32 MB

        found_count = 0
        total_aobs = len(aob_items)

        for region_index in range(10):
            region_start = base_area + (region_index * REGION_SIZE)
            region_end = region_start + REGION_SIZE

            pos = region_start

            while pos < region_end:
                to_read = min(CHUNK_SIZE, region_end - pos)

                # read slightly into next chunk so AoBs crossing chunk borders still get found
                if pos + to_read < region_end:
                    to_read += overlap

                try:
                    chunk = rpcs3_process.read_bytes(pos, to_read)
                except Exception:
                    pos += CHUNK_SIZE
                    continue

                for name, aob in aob_items:
                    if aob.aob_found:
                        continue

                    found_offset = chunk.find(aob._bytes)

                    if found_offset == -1:
                        continue

                    aob.aob_address = pos + found_offset + aob.offset
                    aob.aob_found = True
                    found_count += 1

                    print(f"Found AoB: {name} at {hex(aob.aob_address)}")

                    # do your shit here
                    self.on_aob_found(name, aob)

                    if found_count == total_aobs:
                        print("AoB scan successful")
                        return True

                pos += CHUNK_SIZE

        print("AoB scan finished, but not all AoBs were found")

        for name, aob in aob_items:
            if not aob.aob_found:
                print(f"missing: {name}")

        return False


if __name__ == "__main__":

    Qapp = QApplication(sys.argv)

    menu = base_menu()

    menu_controller = logger_menu_controller(input_type=input_types.keyboard)
    menu_controller.set_menu(menu)

    binds = bind_vals()
    keys = key_vals()

    menu_controller.set_bind([keys.F6])
    

    sys.exit(Qapp.exec_())