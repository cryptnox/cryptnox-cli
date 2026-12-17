"""
Module for handling user authentication using third party solutions signature.
"""
import importlib
import sys
from pathlib import Path
from typing import (
    Dict,
    Type
)

import cryptnox_sdk_py
from cryptnox_sdk_py.card.base import user_key_general_preimage, user_key_sign_preimage

from . import user_key_base

# Handle dynamic module imports for both regular and PyInstaller frozen environments
if getattr(sys, 'frozen', False):
    # When frozen by PyInstaller, explicitly import known submodules
    _submodules = ['hello', 'piv']
    for submodule in _submodules:
        try:
            importlib.import_module("." + submodule, package=__package__)
        except Exception:
            # Optional submodule unavailable in frozen build; skip it
            pass
else:
    # When running normally, dynamically discover submodules
    for path in Path(__file__).parent.iterdir():
        if path.is_dir():
            importlib.import_module("." + path.name, package=__package__)


def add(name: str, card: cryptnox_sdk_py.Card, description: str, puk: str) -> bool:
    """
    Add user key defined by name to the card

    :param str name: Name of user key to add to the card
    :param cryptnox.Card card: Card to which to add the user key
    :param str description: Description of the user key
    :param str puk: PUK code of the card

    :return: Whether the key was added
    :rtype: bool
    """

    try:
        user_key_cls = get_user_key_class(name)
    except ModuleNotFoundError:
        return False

    try:
        user_key = user_key_cls("cryptnox_card" + str(card.serial_number))
    except user_key_base.NotSupportedException as error:
        print(error)

        return False

    if user_key_cls.enabled(card):
        print("Key already exist. First delete the existing one.")

        return False

    description = description or user_key.description
    try:
        public_key = user_key.public_key
    except user_key_base.UserKeyException as error:
        print(error)

        return False

    card.user_key_add(user_key.slot_index, description, public_key, puk)
    print('Checking newly added key')
    nonce = card.user_key_challenge_response_nonce()
    try:
        signature = user_key.sign(user_key_general_preimage(nonce))
    except user_key_base.UserKeyException:
        card.user_key_delete(user_key.slot_index, puk)
        print('User canceled add key')

        return False

    card.user_key_challenge_response_open(user_key.slot_index, signature)
    card.custom_bits[user_key_cls.custom_bit] = 1

    return True


def authenticate(card: cryptnox_sdk_py.Card, message: bytes = b"", musig2: bool = False) -> bool:
    """
    Authenticate the card by using a signature from third party

    Every attempt fetches a fresh single-use card nonce and signs it with the
    domain of the operation (rc.11): general-auth without a message, sign-auth
    (or MuSig2 sign-auth) bound to the message otherwise.

    :param cryptnox_sdk_py.Card card: Card to use to authenticate
    :param bytes message: Message to sign to open the card, if left empty, challenge-response
                          authentication will be used
    :param bool musig2: authorize one MuSig2 partial sign of ``message``

    :return: Authorization was successful
    :rtype: bool
    """
    result = False

    user_key_classes = user_key_base.UserKey.__subclasses__()
    user_key_classes.sort(key=lambda x: x.priority, reverse=True)

    for user_key_cls in user_key_classes:
        try:
            user_key = user_key_cls("cryptnox_card" + str(card.serial_number))
        except user_key_base.NotSupportedException:
            continue

        if not user_key_cls.enabled(card):
            continue

        nonce = card.user_key_challenge_response_nonce()  # single-use: one per attempt
        preimage = (user_key_sign_preimage(nonce, message, musig2) if message
                    else user_key_general_preimage(nonce))
        try:
            signature = user_key.sign(preimage)
        except user_key_base.NotFoundException:
            continue
        except user_key_base.UserKeyException as error:
            print(f"{user_key.name}: {error}")
        else:
            if message:
                result = card.user_key_signature_open(user_key.slot_index, message, signature,
                                                      musig2=musig2)
            else:
                result = card.user_key_challenge_response_open(user_key.slot_index, signature)

            if result:
                break

    return result


def delete(name: str, card: cryptnox_sdk_py.Card, puk: str) -> bool:
    """
    Delete the key from the card

    :param str name: Name of the service which to delete
    :param cryptnox_sdk_py.Card card: Card to use
    :param str puk: PUK code of card
    """
    try:
        user_key_cls = get_user_key_class(name)
    except ModuleNotFoundError:
        return False

    try:
        user_key = user_key_cls("cryptnox_card" + str(card.serial_number))
    except user_key_base.NotSupportedException as error:
        print(error)
        return False

    if not user_key_cls.enabled(card):
        print("Key not found.")
        return False

    try:
        user_key.delete()
    except user_key_base.UserKeyException:
        # Best-effort local key removal; proceed to delete it from the card
        pass

    card.user_key_delete(user_key.slot_index, puk)

    return True


def get(card: cryptnox_sdk_py.Card = None) -> Dict[str, cryptnox_sdk_py.SlotIndex]:
    """
    Get all user key module names and the slot index they are connected to on the card

    :return: A dictionary containing names of services with the slot they take on card
    :rtype: Dict[str, cryptnox_sdk_py.SlotIndex]
    """
    user_keys = {}

    user_key_classes = user_key_base.UserKey.__subclasses__()
    user_key_classes.sort(key=lambda x: x.priority, reverse=True)

    for user_key_cls in user_key_classes:
        try:
            user_key = user_key_cls()
        except user_key_base.NotSupportedException as error:
            print(error)
            continue

        if card and not user_key_cls.enabled(card):
            continue

        user_keys[user_key.name] = user_key.slot_index

    return user_keys


def get_user_key_class(name: str) -> Type[user_key_base.UserKey]:
    for user_key_cls in user_key_base.UserKey.__subclasses__():
        if user_key_cls.name == name:
            return user_key_cls

    raise ModuleNotFoundError
