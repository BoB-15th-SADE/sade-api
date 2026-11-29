import { IsEmail, IsString } from 'class-validator';
import { PartialType as MPartial, OmitType as MOmit } from '@nestjs/mapped-types';
export class CreateUserDto { @IsEmail() email: string; @IsString() name: string; @IsString() password: string; }
export class PatchUserDto extends MPartial(MOmit(CreateUserDto, ['password'] as const)) {}
