import { DataTypes, Model, Sequelize } from 'sequelize';

const sequelize = new Sequelize(process.env.DATABASE_URL as string);

export class Customer extends Model {
  declare id: number;
  declare name: string;
}

Customer.init(
  {
    id: { type: DataTypes.INTEGER, autoIncrement: true, primaryKey: true },
    name: { type: DataTypes.STRING(120), allowNull: false },
    email: { type: DataTypes.STRING, validate: { isEmail: true } },
    tier: { type: DataTypes.ENUM('free', 'pro'), defaultValue: 'free' },
  },
  { sequelize, tableName: 'customers' },
);
