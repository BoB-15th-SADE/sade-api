import { Body, Controller, Get, Post } from '@nestjs/common';
import { InjectModel } from '@nestjs/mongoose';
import { Model } from 'mongoose';
import { Cat } from './cat.schema';

@Controller({ path: 'cats', version: '2' })
export class CatsController {
  constructor(@InjectModel(Cat.name) private catModel: Model<Cat>) {}

  @Get()
  findAll() {
    return this.catModel.find().exec();
  }

  @Post()
  create(@Body('name') name: string, @Body('age') age?: number) {
    return new this.catModel({ name, age }).save();
  }
}
