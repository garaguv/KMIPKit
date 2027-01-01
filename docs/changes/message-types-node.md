Changed: node

- Breaking: in JavaScript, a structure (`types.messageExtension` and the like) without a number or a boolean that it requires is an
  `InvalidArgument` that names it. It was written with a 0, or false. TypeScript asked for it already.
