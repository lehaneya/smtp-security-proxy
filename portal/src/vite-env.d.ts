/// <reference types="vite/client" />
declare module '*.js?worker' {
  const WorkerFactory: new () => Worker;
  export default WorkerFactory;
}
