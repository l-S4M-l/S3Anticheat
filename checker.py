from components.PRIVATEKEY import *
from components.addresses import *
from checkerui import Ui_Form
from PyQt5 import QtCore, QtGui, QtWidgets
from QtTitleBarManager import title_bar_handler
from components.addresses import *
import os
import clipboard
from datetime import datetime

VERSION_NUMBER = "0.0.1"


class main_ui(Ui_Form, QtWidgets.QWidget):
    def setupUi(self, Form):
        super().setupUi(Form)
        title_bar_handler(Form, titlebar=self.title_bar, close_button=self.close_button, minimise_button=self.mini_button)
        self.cwd = os.getcwd().replace("\\","/")

        self.icon.setPixmap(QtGui.QPixmap(f"{self.cwd}/ui/icon.png"))

        self.hashable_json = HASH_VALUES
        self.function_aobs = function_AOBS()

        self.load_defaults()

        self.events()

    def events(self):
        self.check_button.clicked.connect(self.check_hash)

    def load_defaults(self):
        trick_list:list[str] = trick_addresses.list()
        for trick in trick_list:
            trick_var:address = getattr(trick_addresses, trick)

            self.hashable_json["trick_addresses"][trick] = trick_var.default

        aob_list: list[(str, AOB)] = self.function_aobs.items()
        for name, the_aob in aob_list:
            the_aob:AOB = the_aob
            self.hashable_json["function_aobs"][name] = (the_aob.expected_bytes).hex(" ").upper()

        clipboard.copy(json.dumps(self.hashable_json, indent=4))

    def check_hash(self):
        hash_input = self.hash_input.text()
        try:
            seed_input = int(self.seed_input.text())
        except:
            self.popup_message("seed doesn't seem to be correct")
            return

        self.hashable_json["private_key"] = PRIVATEKEY
        self.hashable_json["seed"] = seed_input

        checksum_hash = hash_vals(self.hashable_json)
        if checksum_hash == hash_input:
            self.is_cheated.setText("NO")
        elif checksum_hash != hash_input:
            self.is_cheated.setText("YES")


        local_dt = datetime.fromtimestamp(seed_input)
        run_date = (local_dt.strftime("%d/%m/%Y %H:%M:%S"))
        self.datetime.setText(run_date)
        

    def popup_message(self, message):
        self.message_box = QtWidgets.QMessageBox()
        self.message_box.setText(message)
        self.message_box.show()

if __name__ == "__main__":
    import sys
    app = QtWidgets.QApplication(sys.argv)
    Form = QtWidgets.QWidget()
    ui = main_ui()
    ui.setupUi(Form)
    Form.show()
    sys.exit(app.exec_())