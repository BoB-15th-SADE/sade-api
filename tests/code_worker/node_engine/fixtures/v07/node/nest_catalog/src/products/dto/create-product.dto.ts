import { ApiProperty } from '@nestjs/swagger';
import { Expose, Type } from 'class-transformer';
import { IsArray, IsEmail, IsEnum, IsNumber, IsOptional, IsString, Length, Min, ValidateNested } from 'class-validator';

export enum Category {
  Book = 'book',
  Game = 'game',
}

export class DimensionsDto {
  @IsNumber()
  width: number;

  @IsNumber()
  height: number;
}

export class CreateProductDto {
  @ApiProperty({ description: 'Product name', example: 'Desk lamp' })
  @IsString()
  @Length(3, 80)
  name: string;

  @IsNumber()
  @Min(0)
  price: number;

  @IsEnum(Category)
  category: Category;

  /** Free-form labels */
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  tags?: string[];

  @ValidateNested()
  @Type(() => DimensionsDto)
  dimensions: DimensionsDto;

  @IsEmail()
  @IsOptional()
  contactEmail?: string;

  @Expose({ name: 'sku_code' })
  @IsString()
  sku: string;
}
