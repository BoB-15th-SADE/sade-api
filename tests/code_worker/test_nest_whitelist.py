"""ValidationPipe({ whitelist: true }) strips DTO properties that carry no class-validator metadata from the request;
the class's own component (shared with responses) keeps them."""
import json

import pytest

from sade_code_worker.github_source_reader import SourceSnapshot
from sade_code_worker.scan import scan_snapshot

DTOS = """
import { Allow, IsEmail, IsOptional, IsString, ValidateNested } from 'class-validator';
import { Type } from 'class-transformer';
import { ApiProperty, PartialType, PickType } from '@nestjs/swagger';
export class AddressDto { @IsString() city: string; zip: string; }
export class BaseDto { @IsString() tenant: string; note: string; }
export class CreateUserDto extends BaseDto {
  @IsEmail() email: string;
  provider: string;
  @ApiProperty() @Type(() => String) socialId: string;
  @IsOptional() nick?: string;
  @Allow() raw: string;
  @ValidateNested() @Type(() => AddressDto) address: AddressDto;
  @Type(() => AddressDto) other: AddressDto;
}
export class PatchUserDto extends PartialType(CreateUserDto) {}
export class PickUserDto extends PickType(CreateUserDto, ['email', 'provider'] as const) {}
export class FilterDto { @IsOptional() @IsString() q?: string; page: string; }
"""

CONTROLLER = """
import { Body, Controller, Get, Patch, Post, Put, Query, UsePipes, ValidationPipe } from '@nestjs/common';
import { CreateUserDto, FilterDto, PatchUserDto, PickUserDto } from './dto';
@Controller('users')
export class UsersController {
  @Post() create(@Body() dto: CreateUserDto): CreateUserDto { return dto; }
  @Patch() patch(@Body() dto: PatchUserDto) {}
  @Put() pick(@Body() dto: PickUserDto) {}
  @Get() list(@Query() f: FilterDto) {}
}
"""


def scan(main_pipe, extra=None, controller=CONTROLLER):
    files = {
        "package.json": json.dumps({"name": "app", "dependencies": {"@nestjs/core": "10", "@nestjs/common": "10",
                                                                    "class-validator": "0.14"}}),
        "src/main.ts": f"""import {{ NestFactory }} from '@nestjs/core';
import {{ ValidationPipe }} from '@nestjs/common';
import {{ AppModule }} from './app.module';
import options from './options';
async function bootstrap() {{ const app = await NestFactory.create(AppModule); {main_pipe} await app.listen(3000); }}
bootstrap();
""",
        "src/options.ts": "const options = { transform: true, whitelist: true };\nexport default options;\n",
        "src/app.module.ts": "import { Module } from '@nestjs/common';\nimport { UsersController } from './users.controller';\n"
                             "@Module({ controllers: [UsersController] })\nexport class AppModule {}\n",
        "src/dto.ts": DTOS,
        "src/users.controller.ts": controller,
        **(extra or {}),
    }
    inv = scan_snapshot(SourceSnapshot("acme/x", "https://github.com/acme/x", "a" * 40, None, files), "s")["code_inventory.json"]
    return inv, {(a["method"], a["path"]): a for a in inv["apis"]}


def body_fields(inv, api):
    schema = api["fields"]["request"]["body"]["content"][0]["schema"]
    return field_names(inv, schema)


def field_names(inv, schema):
    while "$ref" in schema:
        schema = inv["$defs"][schema["$ref"].rsplit("/", 1)[-1]]
    return set(schema.get("properties") or {})


def query_names(api):
    return {p["name"] for p in api["fields"]["request"]["parameters"] if p["in"] == "query"}


ALL = {"tenant", "note", "email", "provider", "socialId", "nick", "raw", "address", "other"}
VALIDATED = {"tenant", "email", "nick", "raw", "address"}


@pytest.mark.parametrize("pipe", [
    "app.useGlobalPipes(new ValidationPipe({ whitelist: true }));",
    "app.useGlobalPipes(new ValidationPipe(options));",          # options constant from another module (brocoders)
])
def test_global_whitelist_strips_undecorated_request_properties(pipe):
    inv, apis = scan(pipe)
    create = apis[("POST", "/users")]
    # @IsOptional (CONDITIONAL_VALIDATION) and @Allow (WHITELIST) register metadata and are kept; inherited ones too;
    # @ApiProperty / @Type alone register none
    assert body_fields(inv, create) == VALIDATED
    nested = inv["$defs"]["CreateUserDto.Whitelisted"]["properties"]["address"]
    assert field_names(inv, nested) == {"city"}              # @ValidateNested: the nested DTO is whitelisted too
    # mapped types copy metadata: PartialType all of it, PickType that of the picked keys
    assert body_fields(inv, apis[("PATCH", "/users")]) == VALIDATED
    assert body_fields(inv, apis[("PUT", "/users")]) == {"email"}
    assert query_names(apis[("GET", "/users")]) == {"q"}
    # the class's own component (used by the response here) keeps every property
    assert set(inv["$defs"]["CreateUserDto"]["properties"]) == ALL
    assert set(inv["$defs"]["AddressDto"]["properties"]) == {"city", "zip"}
    response = create["fields"]["responses"][0]["body"]["content"][0]["schema"]
    assert response == {"$ref": "#/$defs/CreateUserDto"}


@pytest.mark.parametrize("pipe", [
    "",
    "app.useGlobalPipes(new ValidationPipe());",
    "app.useGlobalPipes(new ValidationPipe({ whitelist: false }));",
    "app.useGlobalPipes(new ValidationPipe({ whitelist: process.env.W === '1' }));",
])
def test_without_whitelist_every_property_stays(pipe):
    inv, apis = scan(pipe)
    assert body_fields(inv, apis[("POST", "/users")]) == ALL
    assert query_names(apis[("GET", "/users")]) == {"q", "page"}
    assert not any(name.endswith(".Whitelisted") for name in inv["$defs"])


def test_local_validation_pipe_class_is_not_nest_whitelist():
    inv, apis = scan("", {"src/pipe.ts": "export class ValidationPipe { constructor(o?: any) {} }\n"},
                     CONTROLLER.replace("UsePipes, ValidationPipe } from '@nestjs/common';",
                                        "UsePipes } from '@nestjs/common';\nimport { ValidationPipe } from './pipe';")
                     .replace("@Post() create", "@UsePipes(new ValidationPipe({ whitelist: true })) @Post() create"))
    assert body_fields(inv, apis[("POST", "/users")]) == ALL


def test_route_and_parameter_pipes_and_app_pipe():
    controller = CONTROLLER.replace("@Post() create", "@UsePipes(new ValidationPipe({ whitelist: true })) @Post() create") \
        .replace("@Get() list(@Query() f", "@Get() list(@Query(new ValidationPipe({ whitelist: true })) f")
    inv, apis = scan("", controller=controller)
    assert body_fields(inv, apis[("POST", "/users")]) == VALIDATED
    assert query_names(apis[("GET", "/users")]) == {"q"}
    assert body_fields(inv, apis[("PATCH", "/users")]) == ALL     # no pipe on this route

    module = ("import { Module } from '@nestjs/common';\nimport { APP_PIPE } from '@nestjs/core';\n"
              "import { ValidationPipe } from '@nestjs/common';\nimport { UsersController } from './users.controller';\n"
              "@Module({ controllers: [UsersController], providers: [{ provide: APP_PIPE, useValue: new ValidationPipe({ whitelist: true }) }] })\n"
              "export class AppModule {}\n")
    inv, apis = scan("", {"src/app.module.ts": module})
    assert body_fields(inv, apis[("POST", "/users")]) == VALIDATED


def test_array_body_is_stripped_only_by_parse_array_pipe_whitelist():
    # ValidationPipe skips an Array metatype (toValidate), so a global whitelist leaves an array body untouched;
    # ParseArrayPipe validates the items with its own options: only its whitelist strips them
    controller = CONTROLLER.replace("ValidationPipe } from '@nestjs/common';", "ValidationPipe, ParseArrayPipe } from '@nestjs/common';") \
        .replace("@Post() create(@Body() dto: CreateUserDto)", "@Post() create(@Body() dto: CreateUserDto[])") \
        .replace("@Patch() patch(@Body() dto: PatchUserDto)", "@Patch() patch(@Body(new ParseArrayPipe({ items: CreateUserDto })) dto: CreateUserDto[])") \
        .replace("@Put() pick(@Body() dto: PickUserDto)",
                 "@Put() pick(@Body(new ParseArrayPipe({ items: CreateUserDto, whitelist: true })) dto: CreateUserDto[])")
    inv, apis = scan("app.useGlobalPipes(new ValidationPipe({ whitelist: true }));", controller=controller)

    def items(method):
        schema = apis[(method, "/users")]["fields"]["request"]["body"]["content"][0]["schema"]
        assert schema["type"] == "array"
        return field_names(inv, schema["items"])
    assert items("POST") == ALL
    assert items("PATCH") == ALL
    assert items("PUT") == VALIDATED
