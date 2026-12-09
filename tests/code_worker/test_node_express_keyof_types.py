"""keyof indexed access only enumerates keys established by source declarations."""

import pytest

from .test_node_express_indexed_types import assert_selected_types, assert_unresolved, indexed_artifacts


@pytest.mark.parametrize(("expression", "declarations"), [
    ("User[keyof User]", ""),
    ("User[(keyof User) | 'id']", ""),
    ("User[keyof {readonly id?: unknown; 'email': unknown}]", ""),
    ("User[Key]", "type Key = keyof User;"),
    ("Model[keyof Model]", "type Model = User;"),
    ("Model[keyof Model]", "interface Model {id: number; email: string | null}"),
    ("Model[keyof Model]", "declare interface Model {id: number; email: string | null}"),
    ("Model[keyof Model]", "type Base = {id: number}; interface Model extends Base {email: string | null}"),
    ("Model[keyof Model]", "interface Base {id: number} interface Model extends Base {email: string | null}"),
    ("Model[keyof Model]", "type Model = {id: number} & {email: string | null};"),
])
def test_keyof_finite_source_types_reaches_requests_responses_and_openapi(expression, declarations):
    assert_selected_types(indexed_artifacts(expression, declarations))


@pytest.mark.parametrize("declarations", [
    "interface Model {id: number; [key: string]: number | string}",
    "interface Base {[key: string]: number | string} interface Model extends Base {id: number}",
    "interface Base {[key: number]: string} interface Model extends Base {id: number}",
    "interface Model extends Missing {id: number}",
    "type Model = {id: number} & Record<string, number | string>;",
    "type Model = {id: number} & Missing;",
    "type Model = {id: number} | {email: string};",
    "type Model = {id: number} & {id: 1};",
    "interface Model {id: number} interface Model {email: string}",
    "declare interface Model {id: number} declare interface Model {email: string | null}",
    "export declare interface Model {id: number} export declare interface Model {email: string | null}",
    "interface Model {id: number} declare interface Model {email: string | null}",
    "interface Model {id: number; [Symbol.iterator](): Iterator<number>}",
    "type Model = Model;",
    "interface Model<T = string> {id: number; value: T}",
    "import type {Model} from 'external-types';",
])
def test_keyof_does_not_narrow_open_or_incomplete_objects(declarations):
    assert_unresolved(indexed_artifacts("Model[keyof Model]", declarations))


@pytest.mark.parametrize("expression", [
    "User[keyof User | undefined]", "User[keyof User | void]", "User[keyof User | 'missing']",
    "User[keyof Missing | 'id']",
])
def test_keyof_in_a_key_union_does_not_drop_unresolved_alternatives(expression):
    assert_unresolved(indexed_artifacts(expression))


def test_keyof_generic_parameter_does_not_read_a_same_named_source_interface():
    assert_unresolved(indexed_artifacts("Generic<{id: number}>",
                      "interface Model {id: number} type Generic<Model> = User[keyof Model];"))


@pytest.mark.parametrize("module", ["./model", "./barrel"])
def test_keyof_does_not_drop_source_module_augmentation_members(module):
    assert_unresolved(indexed_artifacts("Model[keyof Model]",
        "import type {Model} from './model'; declare module '" + module + "' {interface Model {email:string|null}}", {
            "model.ts": "export interface Model {id:number}",
            "barrel.ts": "export {Model} from './model';",
        }))


def test_keyof_detects_augmentation_in_another_source_file():
    assert_unresolved(indexed_artifacts("Model[keyof Model]",
        "import type {Model} from './model'; import './augment';", {
            "model.ts": "export interface Model {id:number}",
            "augment.ts": "import './model'; declare module './model' {interface Model {email:string|null}}",
        }))


def test_augmentation_of_an_unrelated_module_does_not_hide_known_keys():
    assert_selected_types(indexed_artifacts("User[keyof User]", "import './augment';", {
        "model.ts": "export interface Model {id:number}",
        "augment.ts": "import './model'; declare module './model' {interface Model {email:string|null}}",
    }))
